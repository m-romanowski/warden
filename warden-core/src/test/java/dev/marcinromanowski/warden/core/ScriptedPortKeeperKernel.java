package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.IntFunction;

final class ScriptedPortKeeperKernel implements PortKeeperKernel {

  static final int OWN = 4000;
  static final int UID = 501;
  static final int INTERMEDIATE = 4100;
  static final int KEEPER = 4101;
  static final int PORT = 41_001;
  static final int CONTROL_PLANE = 41_002;
  static final int MARKER = 9;
  static final UUID BOOT = UUID.fromString("5a1e0000-0000-4000-8000-000000000b07");
  static final int[] PASSED = {7, 8};
  private static final int NO_SUCH_PROCESS = 3;
  private static final int NO_CHILD = 10;
  private static final int BAD_DESCRIPTOR = 9;

  final Map<Integer, ScriptedKeeperProcess> processes = new TreeMap<>();
  final List<String> calls = new CopyOnWriteArrayList<>();
  final List<PortKeeperSpawn> spawns = new ArrayList<>();
  final List<String> signals = new CopyOnWriteArrayList<>();
  final List<ScriptedPortKeeperEvents> opened = new CopyOnWriteArrayList<>();
  final ScriptedKeeperProcess own = new ScriptedKeeperProcess(OWN, 1, OWN);
  int spawnError;
  int spawnPid = INTERMEDIATE;
  int intermediateStatus;
  boolean intermediateExits = true;
  int watchError;
  RuntimeException listingFailure;
  Consumer<ScriptedKeeperProcess> keeperShape = _ -> {};
  Consumer<ScriptedPortKeeperKernel> afterSpawn = _ -> {};
  Consumer<ScriptedPortKeeperKernel> onArm = _ -> {};
  private IntFunction<SocketAnswer> ownSockets;
  private long now = 1_000_000_000L;

  ScriptedPortKeeperKernel() {
    own.descriptors.put(7, ScriptedKeeperDescriptor.socket(0xA7, PORT));
    own.descriptors.put(8, ScriptedKeeperDescriptor.socket(0xA7, PORT));
    own.descriptors.put(MARKER, ScriptedKeeperDescriptor.socketAt(0xA9, ScriptedKeeperDescriptor.LINK_LOCAL_LOOPBACK, CONTROL_PLANE));
    processes.put(OWN, own);
  }

  static ScriptedPortKeeperKernel mirroringThisJvm() {
    ScriptedPortKeeperKernel kernel = new ScriptedPortKeeperKernel();
    kernel.own.descriptors.clear();
    long jvm = ProcessHandle.current()
        .pid();
    kernel.ownSockets = descriptor -> FfmHoldSocketBinding.link()
        .socketOf(jvm, descriptor);
    return kernel;
  }

  ScriptedKeeperProcess carrier(int pid, String nonce) {
    ScriptedKeeperProcess carrier = new ScriptedKeeperProcess(pid, 1, pid);
    carrier.arguments = Optional.of(MacOsPortKeeper.arguments(nonce));
    processes.put(pid, carrier);
    return carrier;
  }

  List<Integer> carryingTheNonce(String nonce) {
    return processes.values()
        .stream()
        .filter(process -> !process.exited && process.arguments.filter(arguments -> arguments.contains(nonce))
            .isPresent())
        .map(process -> process.pid)
        .toList();
  }

  boolean unreapedChild() {
    return processes.values()
        .stream()
        .anyMatch(process -> process.ppid == OWN);
  }

  @Override
  public int ownPid() {
    return OWN;
  }

  @Override
  public UUID bootSession() {
    return BOOT;
  }

  @Override
  public List<Integer> ownUserProcesses() {
    calls.add("list");
    if (listingFailure != null) {
      throw listingFailure;
    }
    return processes.values()
        .stream()
        .filter(process -> !process.unlisted)
        .map(process -> process.pid)
        .toList();
  }

  @Override
  public Optional<PortKeeperRead> read(int pid) {
    calls.add("read " + pid);
    ScriptedKeeperProcess process = processes.get(pid);
    if (process == null || process.gone) {
      return Optional.empty();
    }
    if (process.readRefusal != 0 && process.readsBeforeRefusal-- <= 0) {
      throw new PortKeeperReadRefused(pid, process.readRefusalBytes, process.readRefusal);
    }
    return Optional.of(new PortKeeperRead(process.read(), process.exited ? 5 : process.status));
  }

  @Override
  public int sandboxed(int pid) {
    calls.add("sandboxed " + pid);
    ScriptedKeeperProcess process = processes.get(pid);
    return process == null || process.gone ? -1 : process.sandboxed;
  }

  @Override
  public Optional<PortKeeperCommand> command(int pid) {
    calls.add("arguments " + pid);
    ScriptedKeeperProcess process = processes.get(pid);
    return process == null || process.exited || process.gone ? Optional.empty() : process.arguments.map(arguments -> new PortKeeperCommand(
        process.executable, arguments));
  }

  @Override
  public Optional<List<ListedDescriptor>> descriptors(int pid) {
    calls.add("descriptors " + pid);
    ScriptedKeeperProcess process = processes.get(pid);
    if (process == null) {
      return Optional.empty();
    }
    return Optional.of(process.descriptors.entrySet()
        .stream()
        .map(entry -> new ListedDescriptor(entry.getKey(), entry.getValue()
            .type()))
        .toList());
  }

  @Override
  public SocketAnswer socketOf(int pid, int descriptor) {
    calls.add("socket " + pid + " " + descriptor);
    ScriptedKeeperProcess process = processes.get(pid);
    if (pid == OWN && ownSockets != null && !own.descriptors.containsKey(descriptor)) {
      mirror(descriptor);
    }
    ScriptedKeeperDescriptor held = process == null ? null : process.descriptors.get(descriptor);
    if (held == null || held.type() != MacOsPortKeeper.SOCKET) {
      return SocketAnswer.failed(BAD_DESCRIPTOR);
    }
    return SocketAnswer.of(factsOf(held));
  }

  private void mirror(int descriptor) {
    ownSockets.apply(descriptor)
        .facts()
        .ifPresent(facts -> own.descriptors.put(descriptor, ScriptedKeeperDescriptor.socketAt(facts.socket(), addressOf(facts),
            facts.localPort())));
  }

  private static InetAddress addressOf(SocketFacts facts) {
    byte[] local = facts.localAddress();
    try {
      return InetAddress.getByAddress((facts.versions() & ListenerDiscovery.IPV4_FLAG) != 0 ? Arrays.copyOfRange(local, 12, 16)
          : local);
    } catch (UnknownHostException unreadable) {
      throw new IllegalStateException(unreadable);
    }
  }

  private static SocketFacts factsOf(ScriptedKeeperDescriptor held) {
    byte[] local = new byte[16];
    byte[] address = held.address()
        .getAddress();
    boolean ipv4 = address.length == 4;
    System.arraycopy(address, 0, local, ipv4 ? 12 : 0, address.length);
    return new SocketFacts(ListenerDiscovery.TCP_KIND, 0, ipv4 ? ListenerDiscovery.IPV4_FLAG : ListenerDiscovery.IPV6_FLAG, local,
        held.port(), held.socket());
  }

  @Override
  public Optional<String> vnodePath(int pid, int descriptor) {
    calls.add("path " + pid + " " + descriptor);
    ScriptedKeeperProcess process = processes.get(pid);
    ScriptedKeeperDescriptor held = process == null ? null : process.descriptors.get(descriptor);
    return held == null || held.type() != MacOsPortKeeper.VNODE ? Optional.empty() : Optional.of(held.path());
  }

  @Override
  public PortKeeperSpawnAnswer spawn(PortKeeperSpawn spawn) {
    calls.add("spawn");
    spawns.add(spawn);
    if (spawnError != 0) {
      return new PortKeeperSpawnAnswer(spawnError, 0);
    }
    if (spawnPid > 1) {
      ScriptedKeeperProcess intermediate = new ScriptedKeeperProcess(spawnPid, OWN, spawnPid);
      intermediate.arguments = Optional.of(spawn.arguments());
      intermediate.exited = intermediateExits;
      intermediate.exitStatus = intermediateStatus;
      processes.put(spawnPid, intermediate);
      ScriptedKeeperProcess keeper = new ScriptedKeeperProcess(KEEPER, 1, spawnPid);
      keeper.arguments = Optional.of(spawn.arguments());
      for (int standard = 0; standard <= 2; standard++) {
        keeper.descriptors.put(standard, ScriptedKeeperDescriptor.devNull());
      }
      spawn.fileActions()
          .stream()
          .filter(action -> action.action()
              .equals(PortKeeperFileAction.INHERIT))
          .forEach(action -> keeper.descriptors.put(action.descriptor(), own.descriptors.get(action.descriptor())));
      keeperShape.accept(keeper);
      processes.put(KEEPER, keeper);
    }
    afterSpawn.accept(this);
    return new PortKeeperSpawnAnswer(0, spawnPid);
  }

  @Override
  public PortKeeperExit waitNoHang(int child) {
    calls.add("wait " + child);
    ScriptedKeeperProcess process = processes.get(child);
    if (process == null || process.ppid != OWN) {
      return new PortKeeperExit(-1, 0, NO_CHILD);
    }
    if (!process.exited) {
      return new PortKeeperExit(0, 0, 0);
    }
    processes.remove(child);
    return new PortKeeperExit(child, process.exitStatus, 0);
  }

  @Override
  public PortKeeperEvents events() {
    calls.add("events");
    ScriptedPortKeeperEvents events = new ScriptedPortKeeperEvents();
    events.addError = watchError;
    events.onAdd = () -> onArm.accept(this);
    opened.add(events);
    return events;
  }

  @Override
  public int signal(MacOsPortKeeperToken token, int signal) {
    calls.add("signal " + token.pid() + " " + signal);
    signals.add(token.pid() + " " + signal);
    ScriptedKeeperProcess process = processes.get(token.pid());
    if (process == null || process.exited || process.version != token.version()) {
      return NO_SUCH_PROCESS;
    }
    if (process.signalRefusal != 0) {
      return process.signalRefusal;
    }
    if (signal == MacOsPortKeeper.KILL) {
      process.onKill.accept(process);
    }
    if (signal == MacOsPortKeeper.KILL && !process.survivesKill) {
      if (process.ppid == OWN) {
        process.exited = true;
        process.exitStatus = signal;
      } else {
        processes.remove(token.pid());
      }
    }
    return 0;
  }

  @Override
  public long nanoTime() {
    return now;
  }

  @Override
  public void park(long nanos) {
    calls.add("park " + nanos);
    now += nanos;
  }
}
