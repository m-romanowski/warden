package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

final class MacOsPortKeeper {

  static final String PERL = "/usr/bin/perl";
  static final String SCRIPT = "$SIG{$_}=\"IGNORE\" for qw(HUP INT TERM QUIT PIPE TSTP TTIN TTOU);my $p=fork;exit 1 unless"
      + " defined $p;exit 0 if $p;select(undef,undef,undef,undef) while 1";
  static final short SPAWN_FLAGS = 0x0400 | 0x4000 | 0x0008 | 0x0004;
  static final int EMPTY_SIGNAL_MASK = 0;
  static final int SIGNAL_DEFAULTS = 0x7FFF_FFFF & ~(1 << 8) & ~(1 << 16);
  static final String DEV_NULL = "/dev/null";
  static final int READ_ONLY = 0;
  static final int WRITE_ONLY = 1;
  static final int KILL = 9;
  static final int VNODE = 1;
  static final int SOCKET = 2;
  private static final int LAUNCHD = 1;
  private static final int NOT_PERMITTED = 1;
  private static final int SANDBOXED = 1;
  private static final List<Integer> STANDARD_DESCRIPTORS = List.of(0, 1, 2);
  private static final byte[] LINK_LOCAL_ONE = {(byte) 0xfe, (byte) 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  private static PortKeeperKernel loaderKernel;
  private static PortKeeperWatch loaderWatch;

  private final PortKeeperKernel kernel;
  private final PortKeeperWatch watch;
  private final SandboxTimeouts timeouts;
  private final SessionOutbox outbox;
  private MacOsSessionTarget target;
  private int intermediate;
  private MacOsPortKeeperToken spawned;
  private boolean interruptedWhileWaiting;
  private Runnable beforeTheLine = () -> {};

  MacOsPortKeeper(PortKeeperKernel kernel, PortKeeperWatch watch, SandboxTimeouts timeouts, SessionOutbox outbox) {
    this.kernel = Preconditions.nonNull(kernel, "kernel");
    this.watch = Preconditions.nonNull(watch, "watch");
    this.timeouts = Preconditions.nonNull(timeouts, "timeouts");
    this.outbox = Preconditions.nonNull(outbox, "outbox");
  }

  static synchronized MacOsPortKeeper onThisHost(SandboxTimeouts timeouts, SessionOutbox outbox) {
    if (loaderWatch == null) {
      loaderKernel = NativePortKeeperKernel.open();
      loaderWatch = new PortKeeperWatch(loaderKernel);
    }
    return new MacOsPortKeeper(loaderKernel, loaderWatch, timeouts, outbox);
  }

  static List<String> arguments(String nonce) {
    return List.of(PERL, "-t", "-X", "-f", "-C0", "-e", SCRIPT, nonce);
  }

  static PortKeeperCommand command(String nonce) {
    return new PortKeeperCommand(PERL, arguments(nonce));
  }

  synchronized MacOsPortKeeper runningBeforeTheLine(Runnable seam) {
    beforeTheLine = Preconditions.nonNull(seam, "seam");
    return this;
  }

  synchronized MacOsPortKeeperToken spawn(MacOsSessionTarget session) {
    final MacOsSessionOwner owner = Preconditions.nonNull(Preconditions.nonNull(session, "target")
        .owner(), "owner");
    int[] holds = Preconditions.nonNull(session.holds(), "holds")
        .descriptors();
    Optional<ControlPlaneMarker> marker = Preconditions.nonNull(session.marker(), "marker");
    int[] descriptors = marker.map(made -> IntStream.concat(Arrays.stream(holds), IntStream.of(made.descriptor()))
            .toArray())
        .orElse(holds);
    bindTo(session);
    if (spawned != null || intermediate != 0) {
      throw new IllegalStateException("this macOS session already started its port keeper");
    }
    String nonce = owner.metadata()
        .nonce()
        .orElseThrow(() -> refused("a version 1 macOS session record has no nonce for a port keeper"));
    long deadline = kernel.nanoTime() + timeouts.portKeeperStart()
        .toNanos();
    MacOsPortKeeperToken own = ownToken();
    Map<Integer, SocketFacts> sockets = ownSockets(own, descriptors);
    int proxy = portOf(holds, sockets);
    OptionalInt controlPlane = marker.map(made -> OptionalInt.of(markedPort(made, sockets)))
        .orElse(OptionalInt.empty());
    owner.withPorts(new MacOsSessionPorts(proxy, controlPlane));
    MacOsPortKeeperToken armed = null;
    try {
      PortKeeperSpawnAnswer answer = kernel.spawn(new PortKeeperSpawn(PERL, arguments(nonce), List.of(), SPAWN_FLAGS,
          EMPTY_SIGNAL_MASK, SIGNAL_DEFAULTS, fileActions(descriptors)));
      if (answer.error() != 0) {
        throw refused("posix_spawn of the macOS port keeper failed with errno " + answer.error());
      }
      if (answer.pid() <= LAUNCHD) {
        throw refused("posix_spawn of the macOS port keeper answered pid " + answer.pid());
      }
      intermediate = answer.pid();
      awaitIntermediate(deadline);
      MacOsPortKeeperToken keeper = startedKeeper(nonce, own, answer.pid());
      checkDescriptors(keeper, sockets);
      int watchError = watch.arm(keeper, outbox, () -> session.portKeeperEnded(keeper));
      if (watchError != 0) {
        throw refused("the macOS port keeper's exit watch failed with errno " + watchError);
      }
      armed = keeper;
      if (!sameToken(keeper)) {
        throw refused("the macOS port keeper pid " + keeper.pid() + " changed while its exit watch was set");
      }
      beforeTheLine.run();
      owner.withPortKeeper(new MacOsPortKeeperRecord(keeper.pid(), keeper.uid(), keeper.uniqueId(), keeper.version(),
          kernel.bootSession()));
      spawned = keeper;
      return keeper;
    } catch (RuntimeException | Error failure) {
      abandon(nonce, own, armed, failure);
      throw failure;
    } finally {
      restoreInterrupt();
    }
  }

  synchronized List<MacOsPortKeeperToken> release(EndConfirmed proof) {
    MacOsSessionTarget session = Preconditions.nonNull(proof, "proof")
        .target();
    bindTo(session);
    MacOsSessionMetadata metadata = session.owner()
        .metadata();
    if (metadata.nonce()
        .isEmpty()) {
      return List.of();
    }
    try {
      String nonce = metadata.nonce()
          .orElseThrow();
      MacOsPortKeeperToken own = ownToken();
      if (spawned != null) {
        watch.releasing(spawned);
      }
      Optional<MacOsPortKeeperRecord> line = metadata.portKeeper();
      boolean otherBoot = line.isPresent() && !line.get()
          .bootSession()
          .equals(kernel.bootSession());
      if (!otherBoot) {
        long until = kernel.nanoTime() + timeouts.portKeeperRelease()
            .toNanos();
        killIntermediate(own, until);
        List<MacOsPortKeeperToken> signalled = new ArrayList<>();
        List<MacOsPortKeeperToken> unsignalled = new ArrayList<>();
        line.flatMap(record -> lineKeeper(record, unsignalled))
            .ifPresent(keeper -> {
              watch.releasing(keeper);
              kernel.signal(keeper, KILL);
              signalled.add(keeper);
            });
        signalled.addAll(carriers(nonce, own, true, line, unsignalled));
        awaitGone(signalled, until);
      }
      List<MacOsPortKeeperToken> undecided = new ArrayList<>();
      List<MacOsPortKeeperToken> left = new ArrayList<>(carriers(nonce, own, false, line, undecided));
      if (!otherBoot) {
        line.flatMap(record -> lineKeeper(record, undecided))
            .ifPresent(keeper -> addUnlessListed(left, keeper));
      }
      undecided.forEach(keeper -> addUnlessListed(left, keeper));
      if (intermediate > LAUNCHD) {
        addUnlessListed(left, unreapedIntermediate(own));
      }
      return left;
    } finally {
      restoreInterrupt();
    }
  }

  private static void addUnlessListed(List<MacOsPortKeeperToken> left, MacOsPortKeeperToken keeper) {
    if (left.stream()
        .noneMatch(listed -> listed.pid() == keeper.pid())) {
      left.add(keeper);
    }
  }

  private void bindTo(MacOsSessionTarget session) {
    if (target == null) {
      target = session;
    } else if (target != session) {
      throw new IllegalArgumentException("this macOS port keeper belongs to another session's target");
    }
  }

  private MacOsPortKeeperToken ownToken() {
    int pid = kernel.ownPid();
    return kernel.read(pid)
        .map(PortKeeperRead::token)
        .filter(token -> token.pid() == pid)
        .orElseThrow(() -> refused("Cannot read the macOS launcher JVM's own process identity"));
  }

  private Map<Integer, SocketFacts> ownSockets(MacOsPortKeeperToken own, int[] descriptors) {
    if (descriptors.length == 0) {
      throw refused("a macOS port keeper needs at least one descriptor to keep");
    }
    Map<Integer, SocketFacts> sockets = new HashMap<>();
    for (int descriptor : descriptors) {
      if (descriptor <= 2 || sockets.containsKey(descriptor)) {
        throw refused("a macOS port keeper keeps distinct descriptors above 2, not " + Arrays.toString(descriptors));
      }
      sockets.put(descriptor, kernel.socketOf(own.pid(), descriptor)
          .facts()
          .orElseThrow(() -> refused("descriptor " + descriptor + " of the macOS launcher JVM is not a readable socket")));
    }
    return sockets;
  }

  private static int portOf(int[] holds, Map<Integer, SocketFacts> sockets) {
    Set<Integer> ports = Arrays.stream(holds)
        .mapToObj(sockets::get)
        .map(SocketFacts::localPort)
        .collect(Collectors.toSet());
    if (ports.size() != 1 || ports.contains(0)) {
      throw refused("the descriptors a macOS port keeper keeps must hold one port, not " + ports);
    }
    return ports.iterator()
        .next();
  }

  private static int markedPort(ControlPlaneMarker marker, Map<Integer, SocketFacts> sockets) {
    SocketFacts facts = sockets.get(marker.descriptor());
    if (!onTheLinkLocalLoopback(facts) || facts.localPort() != marker.port()) {
      throw refused("the control-plane marker of a macOS port keeper must be on fe80::1%lo0 port " + marker.port() + ", not "
          + facts);
    }
    return marker.port();
  }

  static boolean onTheLinkLocalLoopback(SocketFacts facts) {
    byte[] local = facts.localAddress();
    if ((facts.versions() & ListenerDiscovery.IPV6_FLAG) == 0 || local.length != LINK_LOCAL_ONE.length) {
      return false;
    }
    int embedded = Byte.toUnsignedInt(local[2]) << Byte.SIZE | Byte.toUnsignedInt(local[3]);
    return Arrays.equals(local, 0, 2, LINK_LOCAL_ONE, 0, 2) && Arrays.equals(local, 4, 16, LINK_LOCAL_ONE, 4, 16)
        && embedded == loopbackIndex();
  }

  private static int loopbackIndex() {
    try {
      NetworkInterface loopback = NetworkInterface.getByName(ControlPlaneMarker.LOOPBACK_INTERFACE);
      return loopback == null ? -1 : loopback.getIndex();
    } catch (SocketException unreadable) {
      return -1;
    }
  }

  synchronized OptionalInt keeperHoldingTheMarker(int port) {
    try {
      int uid = ownToken()
          .uid();
      for (int pid : kernel.ownUserProcesses()) {
        if (pid != kernel.ownPid() && ownedBy(pid, uid) && keeperShaped(pid) && holdsTheMarker(pid, port)) {
          return OptionalInt.of(pid);
        }
      }
      return OptionalInt.empty();
    } catch (RuntimeException unreadable) {
      return OptionalInt.empty();
    }
  }

  private boolean ownedBy(int pid, int uid) {
    try {
      return kernel.read(pid)
          .filter(read -> read.token()
              .uid() == uid)
          .isPresent();
    } catch (PortKeeperReadRefused refused) {
      return false;
    }
  }

  private boolean keeperShaped(int pid) {
    return kernel.command(pid)
        .filter(command -> command.executable()
            .equals(PERL) && keeperArguments(command.arguments()))
        .isPresent();
  }

  private static boolean keeperArguments(List<String> arguments) {
    List<String> shape = arguments("");
    return arguments.size() == shape.size() && arguments.subList(0, shape.size() - 1)
        .equals(shape.subList(0, shape.size() - 1));
  }

  private boolean holdsTheMarker(int pid, int port) {
    return kernel.descriptors(pid)
        .orElse(List.of())
        .stream()
        .filter(descriptor -> descriptor.type() == SOCKET)
        .map(descriptor -> kernel.socketOf(pid, descriptor.descriptor())
            .facts())
        .flatMap(Optional::stream)
        .anyMatch(facts -> facts.localPort() == port && onTheLinkLocalLoopback(facts));
  }

  private static List<PortKeeperFileAction> fileActions(int[] descriptors) {
    List<PortKeeperFileAction> actions = new ArrayList<>(List.of(PortKeeperFileAction.open(0, DEV_NULL, READ_ONLY),
        PortKeeperFileAction.open(1, DEV_NULL, WRITE_ONLY), PortKeeperFileAction.open(2, DEV_NULL, WRITE_ONLY)));
    for (int descriptor : descriptors) {
      actions.add(PortKeeperFileAction.inherit(descriptor));
    }
    actions.add(PortKeeperFileAction.chdir("/"));
    return actions;
  }

  private void awaitIntermediate(long deadline) {
    while (true) {
      PortKeeperExit exit = kernel.waitNoHang(intermediate);
      if (exit.result() == intermediate) {
        reaped(exit);
        return;
      }
      if (exit.result() != 0) {
        throw refused("waitpid on the macOS port keeper's intermediate process failed with errno " + exit.errno());
      }
      if (kernel.nanoTime() - deadline >= 0) {
        throw refused("the macOS port keeper's intermediate process did not end within " + timeouts.portKeeperStart());
      }
      pause();
    }
  }

  private void reaped(PortKeeperExit exit) {
    intermediate = 0;
    if (exit.status() != 0) {
      throw refused("the macOS port keeper's intermediate process ended with status " + exit.status());
    }
  }

  private MacOsPortKeeperToken startedKeeper(String nonce, MacOsPortKeeperToken own, int group) {
    List<PortKeeperRead> found = new ArrayList<>();
    List<PortKeeperCommand> foundCommands = new ArrayList<>();
    for (int pid : kernel.ownUserProcesses()) {
      if (pid <= LAUNCHD || pid == own.pid()) {
        continue;
      }
      Optional<PortKeeperRead> read = kernel.read(pid);
      Optional<PortKeeperCommand> command = read.isPresent() ? kernel.command(pid) : Optional.empty();
      if (command.isPresent() && command.get()
          .arguments()
          .contains(nonce)) {
        found.add(read.orElseThrow());
        foundCommands.add(command.get());
      }
    }
    if (found.size() != 1) {
      throw refused("the macOS port keeper scan found " + found.size() + " processes carrying the session's nonce, not one");
    }
    MacOsPortKeeperToken keeper = found.getFirst()
        .token();
    String which = "the macOS port keeper pid " + keeper.pid();
    if (keeper.uid() != own.uid()) {
      throw refused(which + " runs as uid " + keeper.uid() + ", not the launcher's " + own.uid());
    }
    if (keeper.ppid() != LAUNCHD) {
      throw refused(which + " has parent pid " + keeper.ppid() + ", not 1");
    }
    if (keeper.pgid() != group) {
      throw refused(which + " is in process group " + keeper.pgid() + ", not its intermediate's " + group);
    }
    int sandboxed = kernel.sandboxed(keeper.pid());
    if (sandboxed != 0) {
      throw refused(which + " answered sandbox_check " + sandboxed + ", not 0");
    }
    if (!foundCommands.getFirst()
        .equals(command(nonce))) {
      throw refused(which + " carries other arguments than the port keeper's");
    }
    if (!sameToken(keeper)) {
      throw refused(which + " changed between two reads of its identity");
    }
    return keeper;
  }

  private void checkDescriptors(MacOsPortKeeperToken keeper, Map<Integer, SocketFacts> sockets) {
    String which = "the macOS port keeper pid " + keeper.pid();
    List<ListedDescriptor> listed = kernel.descriptors(keeper.pid())
        .orElseThrow(() -> refused("Cannot list the descriptors of " + which));
    Set<Integer> expected = new HashSet<>(STANDARD_DESCRIPTORS);
    expected.addAll(sockets.keySet());
    Set<Integer> held = listed.stream()
        .map(ListedDescriptor::descriptor)
        .collect(Collectors.toSet());
    if (!held.equals(expected) || held.size() != listed.size()) {
      throw refused(which + " holds descriptors " + held + ", not " + expected);
    }
    for (ListedDescriptor descriptor : listed) {
      int number = descriptor.descriptor();
      if (STANDARD_DESCRIPTORS.contains(number)) {
        checkDevNull(which, keeper, descriptor);
        continue;
      }
      Optional<Long> socket = descriptor.type() == SOCKET ? kernel.socketOf(keeper.pid(), number)
          .facts()
          .map(SocketFacts::socket) : Optional.empty();
      if (!socket.equals(Optional.of(sockets.get(number)
          .socket()))) {
        throw refused(which + " holds descriptor " + number + " on another socket than the launcher's");
      }
    }
  }

  private void checkDevNull(String which, MacOsPortKeeperToken keeper, ListedDescriptor descriptor) {
    boolean devNull = descriptor.type() == VNODE && kernel.vnodePath(keeper.pid(), descriptor.descriptor())
        .filter(DEV_NULL::equals)
        .isPresent();
    if (!devNull) {
      throw refused(which + " holds descriptor " + descriptor.descriptor() + " on something other than " + DEV_NULL);
    }
  }

  private boolean sameToken(MacOsPortKeeperToken token) {
    return kernel.read(token.pid())
        .filter(read -> !read.zombie())
        .map(PortKeeperRead::token)
        .filter(token::equals)
        .isPresent();
  }

  private Optional<MacOsPortKeeperToken> lineKeeper(MacOsPortKeeperRecord line, List<MacOsPortKeeperToken> undecided) {
    if (line.pid() <= LAUNCHD) {
      return Optional.empty();
    }
    try {
      return kernel.read(line.pid())
          .filter(read -> !read.zombie())
          .map(PortKeeperRead::token)
          .filter(token -> token.uid() == line.uid() && token.uniqueId() == line.uniqueId() && token.version() == line.pidVersion());
    } catch (PortKeeperReadRefused refused) {
      addUnlessListed(undecided, lineToken(line));
      return Optional.empty();
    }
  }

  private MacOsPortKeeperToken lineToken(MacOsPortKeeperRecord line) {
    if (spawned != null && spawned.pid() == line.pid() && spawned.uniqueId() == line.uniqueId()) {
      return spawned;
    }
    return new MacOsPortKeeperToken(line.pid(), line.uid(), line.uniqueId(), line.pidVersion(), LAUNCHD, 0);
  }

  private MacOsPortKeeperToken unreapedIntermediate(MacOsPortKeeperToken own) {
    MacOsPortKeeperToken unread = new MacOsPortKeeperToken(intermediate, own.uid(), 0, 0, own.pid(), intermediate);
    try {
      return kernel.read(intermediate)
          .map(PortKeeperRead::token)
          .orElse(unread);
    } catch (PortKeeperReadRefused refused) {
      return unread;
    }
  }

  private List<MacOsPortKeeperToken> carriers(String nonce, MacOsPortKeeperToken own, boolean signal,
      Optional<MacOsPortKeeperRecord> line, List<MacOsPortKeeperToken> undecided) {
    PortKeeperCommand expected = command(nonce);
    List<MacOsPortKeeperToken> carriers = new ArrayList<>();
    for (int pid : kernel.ownUserProcesses()) {
      if (pid <= LAUNCHD || pid == own.pid()) {
        continue;
      }
      Optional<PortKeeperRead> first = readOrUndecided(pid, own, line, undecided);
      if (first == null || first.isEmpty() || first.get()
          .zombie() || first.get()
          .token()
          .uid() != own.uid()) {
        continue;
      }
      MacOsPortKeeperToken token = first.get()
          .token();
      int sandboxed = kernel.sandboxed(pid);
      if (sandboxed == SANDBOXED) {
        continue;
      }
      Optional<PortKeeperCommand> command = sandboxed == 0 ? kernel.command(pid) : Optional.empty();
      Optional<PortKeeperRead> again = readOrUndecided(pid, own, line, undecided);
      if (again == null || again.filter(read -> !read.zombie())
          .isEmpty()) {
        continue;
      }
      if (command.isEmpty() || !again.get()
          .token()
          .equals(token)) {
        addUnlessListed(undecided, token);
        continue;
      }
      if (!command.get()
          .equals(expected)) {
        continue;
      }
      if (signal) {
        kernel.signal(token, KILL);
      }
      carriers.add(token);
    }
    return carriers;
  }

  private Optional<PortKeeperRead> readOrUndecided(int pid, MacOsPortKeeperToken own, Optional<MacOsPortKeeperRecord> line,
      List<MacOsPortKeeperToken> undecided) {
    try {
      return kernel.read(pid);
    } catch (PortKeeperReadRefused refused) {
      Optional<MacOsPortKeeperRecord> named = line.filter(record -> record.pid() == pid);
      if (named.isEmpty() && !emptyEperm(refused)) {
        throw refused;
      }
      addUnlessListed(undecided, named.map(this::lineToken)
          .orElseGet(() -> new MacOsPortKeeperToken(pid, own.uid(), 0, 0, 0, 0)));
      return null;
    }
  }

  private void killIntermediate(MacOsPortKeeperToken own, long until) {
    if (intermediate <= LAUNCHD) {
      return;
    }
    kernel.read(intermediate)
        .filter(read -> read.token()
            .ppid() == own.pid() && !read.zombie())
        .ifPresent(read -> kernel.signal(read.token(), KILL));
    while (true) {
      PortKeeperExit exit = kernel.waitNoHang(intermediate);
      if (exit.result() == intermediate || exit.result() < 0) {
        intermediate = 0;
        return;
      }
      if (kernel.nanoTime() - until >= 0) {
        return;
      }
      pause();
    }
  }

  private void awaitGone(List<MacOsPortKeeperToken> signalled, long until) {
    List<MacOsPortKeeperToken> waiting = new ArrayList<>(signalled);
    waiting.removeIf(this::gone);
    while (!waiting.isEmpty() && kernel.nanoTime() - until < 0) {
      pause();
      waiting.removeIf(this::gone);
    }
  }

  private boolean gone(MacOsPortKeeperToken token) {
    try {
      return kernel.read(token.pid())
          .filter(read -> !read.zombie() && read.token()
              .uniqueId() == token.uniqueId())
          .isEmpty();
    } catch (PortKeeperReadRefused refused) {
      return false;
    }
  }

  private static boolean emptyEperm(PortKeeperReadRefused refused) {
    return refused.bytes() == 0 && refused.errno() == NOT_PERMITTED;
  }

  private void abandon(String nonce, MacOsPortKeeperToken own, MacOsPortKeeperToken armed, Throwable failure) {
    try {
      if (armed != null) {
        watch.releasing(armed);
      }
      long until = kernel.nanoTime() + timeouts.portKeeperRelease()
          .toNanos();
      killIntermediate(own, until);
      awaitGone(carriers(nonce, own, true, Optional.empty(), new ArrayList<>()), until);
      List<MacOsPortKeeperToken> left = new ArrayList<>();
      left.addAll(carriers(nonce, own, false, Optional.empty(), left));
      if (!left.isEmpty() || intermediate != 0) {
        failure.addSuppressed(refused("the refused macOS port keeper start left carriers " + left.stream()
            .map(MacOsPortKeeperToken::pid)
            .toList() + (intermediate != 0 ? " and its unreaped intermediate pid " + intermediate : "")));
      }
    } catch (RuntimeException | Error cleanup) {
      failure.addSuppressed(cleanup);
    }
  }

  private void pause() {
    if (Thread.interrupted()) {
      interruptedWhileWaiting = true;
    }
    kernel.park(timeouts.portKeeperReleasePoll()
        .toNanos());
  }

  private void restoreInterrupt() {
    if (interruptedWhileWaiting) {
      interruptedWhileWaiting = false;
      Thread.currentThread()
          .interrupt();
    }
  }

  private static SandboxEstablishmentException refused(String message) {
    return new SandboxEstablishmentException(message);
  }
}
