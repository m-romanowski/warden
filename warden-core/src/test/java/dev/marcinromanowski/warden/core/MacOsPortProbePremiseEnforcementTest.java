package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsPortProbePremiseEnforcementTest {

  private static final String K47 = "K47 ";
  private static final String R12 = "R12 ";
  private static final InetAddress LOOPBACK = PortProbeHolderMain.LOOPBACK;
  private static final String FREE = " none=0 reuseaddr=0";
  private static final String UNBINDABLE = " bind of port 0 errno ";
  private static final String TIME_WAIT = "TIME_WAIT";
  private static final String ON_LOOPBACK = "on-127.0.0.1";
  private static final int REUSE_BINDS = 10_000;
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(60);
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final Duration ACCEPT_LIMIT = Duration.ofSeconds(5);
  private static final Duration TIME_WAIT_LIMIT = Duration.ofSeconds(5);
  private static final Duration SETTLE = Duration.ofMillis(200);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  private static final long NETSTAT_POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(50);
  private static final String NETSTAT = "/usr/sbin/netstat";
  private static final String SYSCTL = "/usr/sbin/sysctl";

  @TempDir
  private Path temporary;

  private final FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();

  @Test
  void bindProbeOfEveryHoldKindLiveAfterTheHoldersKillAndUnderAnActivelyClosedTimeWait() throws Exception {
    List<String> printed = new ArrayList<>();
    printed.add(K47 + "probe flags none: SO_REUSEADDR 0 SO_REUSEPORT 0, reuseaddr: SO_REUSEADDR 1 SO_REUSEPORT 0, IPV6_V6ONLY 1"
        + " on every IPv6 probe, each probe binds and closes and never listens or connects");
    printed.add(K47 + sysctl("net.inet.tcp.msl"));
    printed.add(K47 + "SKIPPED removed-address needs root");
    Map<String, InetAddress> kinds = PortProbeHolderMain.kinds();
    List<String> controls = new ArrayList<>();
    for (Map.Entry<String, InetAddress> kind : kinds.entrySet()) {
      controls.add(K47 + "control " + kind.getKey() + freePortProbe(kind.getValue()));
    }
    printed.addAll(controls);
    final List<String> holderLines = holdAndKill(kinds, printed);
    List<String> timeWaits = new ArrayList<>();
    for (Map.Entry<String, InetAddress> kind : kinds.entrySet()) {
      timeWaits.add(timeWaitProbe(kind.getKey(), kind.getValue(), LOOPBACK, LOOPBACK, ON_LOOPBACK));
      InetAddress own = listenedFor(kind.getKey(), kind.getValue());
      if (!own.equals(LOOPBACK)) {
        printed.add(timeWaitProbe(kind.getKey(), kind.getValue(), own, connectedFor(own), "on-own-address"));
      }
    }
    printed.addAll(timeWaits);
    printed.forEach(System.out::println);

    assertThat(controls)
        .hasSize(kinds.size())
        .allMatch(line -> line.endsWith(FREE) || line.contains(" " + PortProbeHolderMain.OFF_LOOPBACK) && line.contains(UNBINDABLE));
    assertThat(holderLines)
        .last()
        .isEqualTo(PortProbeHolderMain.READY);
    assertThat(kinds.keySet())
        .allMatch(kind -> holderLines.stream()
            .anyMatch(line -> line.startsWith("hold " + kind + " ") || unbindableOffLoopback(kind, controls)));
    assertThat(printed)
        .anyMatch(line -> line.startsWith(K47 + "holder pid ") && line.endsWith(" SIGKILL ended true exit 137"));
    assertThat(timeWaits)
        .hasSize(kinds.size())
        .allMatch(line -> line.contains(" " + TIME_WAIT + " seen yes "));
  }

  private static boolean unbindableOffLoopback(String kind, List<String> controls) {
    return kind.startsWith(PortProbeHolderMain.OFF_LOOPBACK) && controls.stream()
        .anyMatch(line -> line.startsWith(K47 + "control " + kind + UNBINDABLE));
  }

  @Test
  void freedPortReuseRate() throws IOException {
    int freed = ephemeral();
    int bound = 0;
    int hits = 0;
    Set<Integer> distinct = new HashSet<>();
    for (int bind = 0; bind < REUSE_BINDS; bind++) {
      int port = ephemeral();
      if (port > 0) {
        bound++;
      }
      if (port == freed) {
        hits++;
      }
      distinct.add(port);
    }
    List<String> printed = new ArrayList<>();
    printed.add(R12 + "P " + freed);
    printed.add(R12 + "binds " + REUSE_BINDS + " bound " + bound + " landed on P " + hits + " distinct ports " + distinct.size());
    printed.add(R12 + sysctl("net.inet.ip.portrange.first", "net.inet.ip.portrange.last", "net.inet.ip.portrange.hifirst",
        "net.inet.ip.portrange.hilast", "net.inet.ip.portrange.randomized"));
    printed.forEach(System.out::println);

    assertThat(freed)
        .isPositive();
    assertThat(bound)
        .isEqualTo(REUSE_BINDS);
    assertThat(printed)
        .hasSize(3);
  }

  private List<String> holdAndKill(Map<String, InetAddress> kinds, List<String> printed) throws IOException, InterruptedException {
    Path protocol = temporary.toRealPath()
        .resolve("protocol");
    try (ServerSocketChannel peer = ServerSocketChannel.open(StandardProtocolFamily.INET)) {
      peer.bind(new InetSocketAddress(LOOPBACK, 0));
      peer.configureBlocking(false);
      Process holder = holder(protocol, portOf(peer));
      long pid = holder.pid();
      SocketChannel accepted = null;
      try {
        List<String> holderLines = protocolLines(holder, protocol);
        holderLines.forEach(line -> printed.add(K47 + "holder " + line));
        Map<String, Integer> ports = heldPorts(holderLines);
        if (ports.keySet()
            .stream()
            .anyMatch(kind -> kind.startsWith(PortProbeHolderMain.OUTGOING))) {
          accepted = acceptWithin(peer);
          printed.add(K47 + "outgoing peer accepted " + (accepted != null));
        }
        probeEach(ports, kinds, "live", printed);
        holder.destroyForcibly();
        boolean ended = holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
        printed.add(K47 + "holder pid " + pid + " SIGKILL ended " + ended + " exit " + (ended ? holder.exitValue() : "-"));
        probeEach(ports, kinds, "killed", printed);
        if (accepted != null) {
          accepted.close();
          accepted = null;
          LockSupport.parkNanos(SETTLE.toNanos());
          probeEach(outgoingOnly(ports), kinds, "killed-and-peer-closed", printed);
        }
        return holderLines;
      } finally {
        if (accepted != null) {
          accepted.close();
        }
        if (holder.isAlive()) {
          holder.destroyForcibly();
        }
      }
    }
  }

  private void probeEach(Map<String, Integer> ports, Map<String, InetAddress> kinds, String phase, List<String> printed)
      throws IOException {
    for (Map.Entry<String, Integer> held : ports.entrySet()) {
      int port = held.getValue();
      String probed = probes(kinds.get(held.getKey()), port);
      printed.add(K47 + phase + " " + held.getKey() + " port " + port + probed + " netstat " + tcpStates(port));
    }
  }

  private static Map<String, Integer> outgoingOnly(Map<String, Integer> ports) {
    Map<String, Integer> outgoing = new LinkedHashMap<>();
    ports.forEach((kind, port) -> {
      if (kind.startsWith(PortProbeHolderMain.OUTGOING)) {
        outgoing.put(kind, port);
      }
    });
    return outgoing;
  }

  private String timeWaitProbe(String kind, InetAddress probed, InetAddress listen, InetAddress connect, String where) {
    int port;
    try {
      port = activelyClosed(listen, connect);
    } catch (IOException | RuntimeException failure) {
      return K47 + "timewait " + where + " " + kind + " setup failed " + String.valueOf(failure)
          .replace('\n', ' ');
    }
    try {
      List<String> states = awaitTimeWait(port);
      boolean seen = states.stream()
          .anyMatch(state -> state.endsWith(" " + TIME_WAIT));
      return K47 + "timewait " + where + " " + kind + " port " + port + " " + TIME_WAIT + " seen " + (seen ? "yes" : "no")
          + " netstat " + states + probes(probed, port);
    } catch (IOException unreadable) {
      return K47 + "timewait " + where + " " + kind + " port " + port + " netstat failed " + unreadable;
    }
  }

  private static int activelyClosed(InetAddress listen, InetAddress connect) throws IOException {
    try (ServerSocketChannel listener = ServerSocketChannel.open(familyOf(listen))) {
      listener.setOption(StandardSocketOptions.SO_REUSEADDR, true);
      listener.bind(new InetSocketAddress(listen, 0));
      int port = portOf(listener);
      try (SocketChannel client = SocketChannel.open(familyOf(connect))) {
        client.connect(new InetSocketAddress(connect, port));
        SocketChannel accepted = listener.accept();
        accepted.close();
        int read = client.read(ByteBuffer.allocate(1));
        if (read != -1) {
          throw new IllegalStateException("the client read " + read + " bytes instead of the end of the accepted connection");
        }
      }
      return port;
    }
  }

  private static InetAddress listenedFor(String kind, InetAddress address) {
    if (kind.startsWith(PortProbeHolderMain.LISTENER_COPY) || kind.startsWith(PortProbeHolderMain.OUTGOING)) {
      return LOOPBACK;
    }
    return address;
  }

  private static InetAddress connectedFor(InetAddress listen) {
    if (!listen.isAnyLocalAddress()) {
      return listen;
    }
    return listen instanceof Inet6Address ? PortProbeHolderMain.IPV6_LOOPBACK : LOOPBACK;
  }

  private String freePortProbe(InetAddress address) {
    int descriptor = binding.open(address instanceof Inet6Address);
    if (descriptor < 0) {
      return " open errno " + -descriptor;
    }
    int port;
    try {
      int bound = binding.bindAddress(descriptor, address, 0);
      if (bound < 0) {
        return UNBINDABLE + -bound;
      }
      port = binding.socketOf(ProcessHandle.current()
          .pid(), descriptor)
          .facts()
          .orElseThrow()
          .localPort();
    } finally {
      binding.close(descriptor);
    }
    return " free port " + port + probes(address, port);
  }

  private String probes(InetAddress address, int port) {
    return " none=" + probe(address, port, false) + " reuseaddr=" + probe(address, port, true);
  }

  private String probe(InetAddress address, int port, boolean reuseAddress) {
    boolean ipv6 = address instanceof Inet6Address;
    int descriptor = binding.open(ipv6);
    if (descriptor < 0) {
      return "open" + descriptor;
    }
    try {
      int reuse = binding.set(descriptor, HoldSocketOption.SO_REUSEADDR, reuseAddress);
      int reusePort = binding.set(descriptor, HoldSocketOption.SO_REUSEPORT, false);
      int only = ipv6 ? binding.set(descriptor, HoldSocketOption.IPV6_V6ONLY, true) : 0;
      if (reuse < 0 || reusePort < 0 || only < 0) {
        return "setsockopt" + reuse + "/" + reusePort + "/" + only;
      }
      return Integer.toString(binding.bindAddress(descriptor, address, port));
    } finally {
      binding.close(descriptor);
    }
  }

  private static List<String> awaitTimeWait(int port) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(TIME_WAIT_LIMIT);
    List<String> states = tcpStates(port);
    while (states.stream()
        .noneMatch(state -> state.endsWith(" " + TIME_WAIT)) && deadline.ahead()) {
      LockSupport.parkNanos(NETSTAT_POLL_NANOS);
      states = tcpStates(port);
    }
    return states;
  }

  private static List<String> tcpStates(int port) throws IOException {
    String local = "." + port;
    List<String> states = new ArrayList<>();
    SandboxExecResult netstat = TestProcesses.run(List.of(NETSTAT, "-an"));
    if (netstat.exitCode() != 0) {
      throw new IOException(NETSTAT + " -an exited " + netstat.exitCode() + ": " + netstat.output());
    }
    for (String line : netstat.output()
        .lines()
        .toList()) {
      String[] columns = line.trim()
          .split("\\s+");
      if (columns.length >= 6 && columns[0].startsWith("tcp") && columns[3].endsWith(local)) {
        states.add(columns[0] + " " + columns[3] + " " + columns[4] + " " + columns[5]);
      }
    }
    return states;
  }

  private static String sysctl(String... names) throws IOException {
    List<String> command = new ArrayList<>(List.of(SYSCTL));
    command.addAll(List.of(names));
    SandboxExecResult read = TestProcesses.run(command);
    return "sysctl exit " + read.exitCode() + " " + String.join(", ", read.output()
        .strip()
        .lines()
        .toList());
  }

  private static int ephemeral() throws IOException {
    try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.INET)) {
      channel.bind(new InetSocketAddress(LOOPBACK, 0));
      InetSocketAddress local = (InetSocketAddress) channel.getLocalAddress();
      return local.getPort();
    }
  }

  private static int portOf(ServerSocketChannel listener) throws IOException {
    InetSocketAddress local = (InetSocketAddress) listener.getLocalAddress();
    return local.getPort();
  }

  private static StandardProtocolFamily familyOf(InetAddress address) {
    return address instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
  }

  private static SocketChannel acceptWithin(ServerSocketChannel peer) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(ACCEPT_LIMIT);
    SocketChannel accepted = peer.accept();
    while (accepted == null && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      accepted = peer.accept();
    }
    return accepted;
  }

  private static Map<String, Integer> heldPorts(List<String> holderLines) {
    Map<String, Integer> ports = new LinkedHashMap<>();
    for (String line : holderLines) {
      String[] fields = line.split(" ");
      if (fields.length == 3 && fields[0].equals("hold")) {
        ports.put(fields[1], Integer.parseInt(fields[2]));
      }
    }
    return ports;
  }

  private Process holder(Path protocol, int peer) throws IOException {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        PortProbeHolderMain.class.getName(), protocol.toString(), Integer.toString(peer));
    Process holder = TestProcesses.start(command, temporary.toRealPath(), Map.of());
    if (holder.pid() <= 1) {
      throw new IllegalStateException("the holder JVM started with pid " + holder.pid());
    }
    return holder;
  }

  private static List<String> protocolLines(Process holder, Path protocol) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (holder.isAlive() && deadline.ahead()) {
      if (Files.exists(protocol)) {
        String written = Files.readString(protocol);
        if (written.endsWith(PortProbeHolderMain.READY + "\n")) {
          return written.lines()
              .toList();
        }
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return List.of("no protocol, holder alive " + holder.isAlive());
  }
}
