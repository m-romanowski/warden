package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class BwrapProxyBudgetEnforcementTest {

  private static final int BOUND = 2;
  private static final long POLL_MILLIS = 50;
  private static final long DRAIN_WAIT_MILLIS = 10_000;
  private static final long KEPT_ALIVE_MILLIS = 10_000;
  private static final long WAIT_MILLIS = 20_000;
  private static final int SESSIONS = 10;
  private static final int CONTROL_PLANE_REQUESTS = SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS;
  private static final int[] RELAY_CONNECTIONS = {0, CONTROL_PLANE_REQUESTS, 4 * CONTROL_PLANE_REQUESTS};
  private static final int LOADED_SESSIONS = 3;
  private static final int LOADED_REQUESTS = 48;
  private static final long LOADED_WINDOW_MILLIS = 4_000;
  private static final long SLOW_DENIAL_MILLIS = 3_000;
  private static final String BURST_MARKER = "BURST-SENT";
  private static final long IDLE_REAPER_MILLIS = 75_000;
  private static final int SAMPLE_WINDOW_MILLIS_INT = 1_000;
  private static final int SANDBOX_CONTROL_PLANE_PORT = 9876;
  private static final int SOCKET_TIMEOUT_MILLIS = 5_000;
  private static final long SAMPLE_WINDOW_MILLIS = 1_000;
  private static final long SAMPLE_MILLIS = 5;
  private static final ProxyFixedShare LINUX = ProxyFixedShare.onLinux(CONTROL_PLANE_REQUESTS);
  private static final long LINUX_THREADS = ProxyBudgetLedger.threadsFor(SandboxLimits.DEFAULT_PROXY_THREADS, LINUX);
  private static final String LISTENER_MARKER = "CONTROL-PLANE-LISTENING";
  private static final String BRIDGE_PROBE = String.join("\n", List.of(
      "import os, socket, sys, time",
      "def connect():",
      "    s = socket.create_connection(('127.0.0.1', " + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT + "))",
      "    s.settimeout(10)",
      "    return s",
      "def await_step(name):",
      "    while not os.path.exists(os.path.join(sys.argv[2], name)):",
      "        time.sleep(0.02)",
      "time.sleep(1)",
      "print('READY', flush=True)",
      "await_step('open')",
      "held = [connect(), connect()]",
      "time.sleep(1)",
      "past = connect()",
      "head = past.recv(64)",
      "print('PAST ' + head.split(b'\\r\\n')[0].decode(), flush=True)",
      "await_step('end')",
      "if sys.argv[1] != 'keep':",
      "    past.close()",
      "print('ENDED', flush=True)",
      "await_step('done')"
  )) + "\n";

  @Test
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void refusesTheConnectionPastTheBoundThroughTheBridgeAndEndsItsBridgeChild(@TempDir Path directory) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    BridgeChildren children = bridgeChildren(directory, "close", DRAIN_WAIT_MILLIS, diagnostics);
    System.out.println("B18 bridge children: " + children);

    assertThat(children.past())
        .isEqualTo("PAST HTTP/1.1 503 Service Unavailable");
    assertThat(children.during())
        .isEqualTo(children.base() + BOUND + 1);
    assertThat(children.after())
        .isEqualTo(children.base() + BOUND);
    assertThat(children.endedMillis())
        .isLessThanOrEqualTo(InputDrain.DRAIN_MILLIS);
    assertThat(diagnostics)
        .contains("refused=connection-cap served=2 refusing=1");
  }

  @Test
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void keepsaRefusedConnectionsBridgeChildForTheBridgesHalfCloseTimeoutWhileThePayloadKeepsItsSocket(@TempDir Path directory)
      throws Exception {
    BridgeChildren children = bridgeChildren(directory, "keep", KEPT_ALIVE_MILLIS, new CopyOnWriteArrayList<>());
    System.out.println("B19 bridge child of a kept refused connection: " + children);

    assertThat(children.past())
        .isEqualTo("PAST HTTP/1.1 503 Service Unavailable");
    assertThat(children.endedMillis())
        .isGreaterThanOrEqualTo(KEPT_ALIVE_MILLIS);
    assertThat(children.after())
        .isEqualTo(children.base() + BOUND + 1);
    assertThat(children.bridge())
        .containsSequence("-t", String.valueOf(TimeUnit.MILLISECONDS.toSeconds(SandboxProxyServer.IDLE_TIMEOUT_MILLIS)));
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void recordsWhataBlockingConnectDoesOnaFullUnixBacklog(@TempDir Path directory) throws Exception {
    Path socket = directory.resolve("full.sock");
    List<String> outcomes = new ArrayList<>();
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
      listener.bind(UnixDomainSocketAddress.of(socket), 1);
      List<SocketChannel> waiting = new ArrayList<>();
      try {
        for (int each = 0; each < 4; each++) {
          long started = System.nanoTime();
          SandboxExecResult socat = TestProcesses.run(List.of(
              "timeout", "3", "socat", "-u", "OPEN:/dev/null", "UNIX-CONNECT:" + socket
          ));
          outcomes.add("socat exit=" + socat.exitCode() + " after " + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
              + " ms");
          SocketChannel java = SocketChannel.open(StandardProtocolFamily.UNIX);
          waiting.add(java);
          Thread connecting = Thread.ofPlatform()
              .start(() -> connectQuietly(java, socket));
          connecting.join(1_000);
          outcomes.add("java blocking connect " + (connecting.isAlive() ? "still blocked after 1000 ms" : "returned, connected="
              + java.isConnected()));
        }
      } finally {
        for (SocketChannel each : waiting) {
          each.close();
        }
      }
    }
    System.out.println("B21 full af_unix backlog of 1: " + outcomes);

    assertThat(outcomes)
        .hasSize(8);
  }

  @Test
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void releasesTheReservationOfaLaunchThatFailedAfterLoadingItsPolicy(@TempDir Path directory) {
    List<Long> reservedDuringTheLaunch = new ArrayList<>();
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), line -> reservedDuringTheLaunch.add(
        ledger.reservedDescriptors()), InetAddress.getLoopbackAddress(), ledger, List::of);
    SandboxLaunchRequest startsInNoDirectory = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(directory)
        .workingDirectory(directory.resolve("absent")
            .toFile())
        .logFile(directory.resolve("launch.log")
            .toFile())
        .limits(new SandboxLimits(BOUND))
        .build();

    assertThatThrownBy(() -> launcher.launch(startsInNoDirectory))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("Failed to start sandboxed process");
    assertThat(reservedDuringTheLaunch)
        .contains(ProxyBudgetLedger.descriptorsFor(BOUND, LINUX, 0));
    assertThat(ledger.reservedDescriptors())
        .isZero();
    assertThat(ledger.reservedThreads())
        .isZero();
  }

  @Test
  @Timeout(value = 600, unit = TimeUnit.SECONDS)
  void holdsEachLinuxSessionWithinItsFixedShare(@TempDir Path directory) throws Exception {
    assertEachSessionStaysWithinItsShare(directory, SESSIONS, SandboxLimits.defaults());
  }

  @Test
  @Timeout(value = 600, unit = TimeUnit.SECONDS)
  void holdsEachLinuxSessionThatServesTheMostControlPlaneCallersWithinItsFixedShare(@TempDir Path directory) throws Exception {
    assertEachSessionStaysWithinItsShare(directory, LOADED_SESSIONS, SandboxLimits.defaults()
        .withControlPlaneConnections(SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS));
  }

  private static void assertEachSessionStaysWithinItsShare(Path directory, int count, SandboxLimits limits) throws Exception {
    final int callers = limits.controlPlaneConnections();
    final ProxyFixedShare fixed = ProxyFixedShare.onLinux(callers);
    final long reservedThreads = ProxyBudgetLedger.threadsFor(limits.proxyThreads(), fixed);
    UnixOperatingSystemMXBean descriptors = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    List<SandboxedProcess> sessions = new ArrayList<>();
    List<Socket> requests = new ArrayList<>();
    List<long[]> shares = new ArrayList<>();
    try {
      AtomicLong mostDescriptors = new AtomicLong();
      AtomicLong mostThreads = new AtomicLong();
      AtomicBoolean sampling = new AtomicBoolean(true);
      warmTheJvmsFirstUseThreads();
      awaitNoIdleReaper();
      final String kindsBefore = descriptorKinds();
      Thread sampler = Thread.ofPlatform()
          .daemon()
          .start(() -> sample(sampling, mostDescriptors, mostThreads));
      for (int session = 0; session < count; session++) {
        Thread.sleep(SAMPLE_WINDOW_MILLIS);
        final long descriptorsBefore = descriptors.getOpenFileDescriptorCount();
        final long threadsBefore = threads.getThreadCount();
        mostDescriptors.set(descriptorsBefore);
        mostThreads.set(threadsBefore);
        Path workspace = Files.createDirectory(directory.toRealPath()
            .resolve("session-" + session));
        Path logFile = workspace.resolve("launch.log");
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), NoOp::ignore)
            .launch(controlPlaneRequest(workspace, logFile, limits));
        sessions.add(process);
        awaitLine(logFile, LISTENER_MARKER);
        URI controlPlane = process.controlPlaneUri()
            .orElseThrow();
        for (int request = 0; request < callers; request++) {
          requests.add(heldRequest(controlPlane, "ping-" + session + "-" + request));
        }
        Thread.sleep(SAMPLE_WINDOW_MILLIS);
        long settledDescriptors = descriptors.getOpenFileDescriptorCount() - descriptorsBefore - callers;
        long settledThreads = threads.getThreadCount() - threadsBefore;
        shares.add(new long[] {session, mostDescriptors.get() - descriptorsBefore - callers,
            mostThreads.get() - threadsBefore, settledDescriptors, settledThreads});
        if (session == 0) {
          System.out.println("B39 descriptors by kind before the first session: " + kindsBefore + ", with it: " + descriptorKinds());
        }
      }
      sampling.set(false);
      sampler.join();
    } finally {
      for (Socket request : requests) {
        request.close();
      }
      for (SandboxedProcess session : sessions) {
        session.close();
      }
    }
    for (long[] share : shares) {
      System.out.println("B39 callers " + callers + " session " + share[0] + " peak descriptors=" + share[1] + " threads=" + share[2]
          + " settled descriptors=" + share[3] + " threads=" + share[4]);
    }

    assertThat(shares)
        .hasSize(count)
        .allMatch(share -> share[1] <= fixed.descriptors())
        .allMatch(share -> share[2] <= reservedThreads);
  }

  @Test
  @Timeout(value = 600, unit = TimeUnit.SECONDS)
  void holdsEachLinuxSessionsThreadsWithinItsReservationWithItsPoolFull(@TempDir Path directory) throws Exception {
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    List<SandboxedProcess> sessions = new ArrayList<>();
    List<Socket> requests = new ArrayList<>();
    List<Long> peaks = new ArrayList<>();
    try {
      AtomicLong mostDescriptors = new AtomicLong();
      AtomicLong mostThreads = new AtomicLong();
      AtomicBoolean sampling = new AtomicBoolean(true);
      warmTheJvmsFirstUseThreads();
      awaitNoIdleReaper();
      Thread sampler = Thread.ofPlatform()
          .daemon()
          .start(() -> sample(sampling, mostDescriptors, mostThreads));
      for (int session = 0; session < LOADED_SESSIONS; session++) {
        Thread.sleep(SAMPLE_WINDOW_MILLIS);
        final long threadsBefore = threads.getThreadCount();
        mostThreads.set(threadsBefore);
        Path workspace = Files.createDirectory(directory.toRealPath()
            .resolve("loaded-" + session));
        Path logFile = workspace.resolve("launch.log");
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(),
            BwrapProxyBudgetEnforcementTest::slowOnDenials)
            .launch(loadedRequest(workspace, logFile));
        sessions.add(process);
        awaitLine(logFile, LISTENER_MARKER);
        URI controlPlane = process.controlPlaneUri()
            .orElseThrow();
        for (int request = 0; request < CONTROL_PLANE_REQUESTS; request++) {
          requests.add(heldRequest(controlPlane, "loaded-" + session + "-" + request));
        }
        Files.writeString(workspace.resolve("go"), "go");
        awaitLine(logFile, BURST_MARKER);
        Thread.sleep(LOADED_WINDOW_MILLIS);
        peaks.add(mostThreads.get() - threadsBefore);
      }
      sampling.set(false);
      sampler.join();
    } finally {
      for (Socket request : requests) {
        request.close();
      }
      for (SandboxedProcess session : sessions) {
        session.close();
      }
    }
    peaks.forEach(peak -> System.out.println("R8 loaded session thread peak=" + peak + " reserved=" + LINUX_THREADS));

    assertThat(peaks)
        .hasSize(LOADED_SESSIONS)
        .allMatch(peak -> peak <= LINUX_THREADS)
        .anyMatch(peak -> peak == LINUX_THREADS);
  }

  private static void slowOnDenials(String line) {
    if (line.endsWith("decision=DENY")) {
      try {
        Thread.sleep(SLOW_DENIAL_MILLIS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private static SandboxLaunchRequest loadedRequest(Path workspace, Path logFile) {
    String payload = "socat TCP-LISTEN:" + SANDBOX_CONTROL_PLANE_PORT + ",bind=127.0.0.1,reuseaddr,fork EXEC:/bin/cat &"
        + " echo " + LISTENER_MARKER + "; i=0; while [ ! -e '" + workspace.resolve("go") + "' ] && [ $i -lt 600 ]; do sleep 0.1;"
        + " i=$((i + 1)); done; for n in $(seq 1 " + LOADED_REQUESTS + "); do curl -s -o /dev/null -m 60 http://denied.example/ & done;"
        + " echo " + BURST_MARKER + "; wait; sleep 300";
    return SandboxLaunchRequest.command("/bin/sh", "-c", payload)
        .sandboxRoot(workspace)
        .logFile(logFile.toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + SANDBOX_CONTROL_PLANE_PORT))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "workspace", AccessKind.READ, AccessKind.WRITE))
        .build();
  }

  @Test
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void growsTheRelaysShareOutsideTheReservationByTheCallersThatWaitForaConnection(@TempDir Path directory) throws Exception {
    UnixOperatingSystemMXBean descriptors = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    Path workspace = Files.createDirectory(directory.toRealPath()
        .resolve("relay"));
    Path logFile = workspace.resolve("launch.log");
    List<Socket> requests = new ArrayList<>();
    List<String> measured = new ArrayList<>();
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), NoOp::ignore)
        .launch(controlPlaneRequest(workspace, logFile, SandboxLimits.defaults()))) {
      awaitLine(logFile, LISTENER_MARKER);
      URI controlPlane = process.controlPlaneUri()
          .orElseThrow();
      Thread.sleep(SAMPLE_WINDOW_MILLIS);
      for (int connections : RELAY_CONNECTIONS) {
        while (requests.size() < connections) {
          requests.add(openedRequest(controlPlane, "relay-" + requests.size()));
        }
        Thread.sleep(SAMPLE_WINDOW_MILLIS);
        measured.add(connections + " " + threads.getThreadCount() + " " + (descriptors.getOpenFileDescriptorCount() - connections));
      }
    } finally {
      for (Socket request : requests) {
        request.close();
      }
    }
    measured.forEach(line -> System.out.println("RELAY connections threads descriptors: " + line));
    long[] first = fields(measured.getFirst());
    long[] last = fields(measured.getLast());
    long added = last[0] - first[0];

    assertThat(last[1] - first[1])
        .isGreaterThanOrEqualTo(added);
    assertThat(last[2] - first[2])
        .isGreaterThanOrEqualTo(added);
  }

  private static long[] fields(String line) {
    String[] parts = line.split(" ");
    return new long[] {Long.parseLong(parts[0]), Long.parseLong(parts[1]), Long.parseLong(parts[2])};
  }

  private static void warmTheJvmsFirstUseThreads() throws Exception {
    try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      Thread warming = Thread.ofVirtual()
          .start(() -> {
            try (Socket client = new Socket(InetAddress.getByName("localhost"), listener.getLocalPort());
                Socket accepted = listener.accept()) {
              client.setSoTimeout(SAMPLE_WINDOW_MILLIS_INT);
              Thread.sleep(POLL_MILLIS);
              accepted.getOutputStream()
                  .write('w');
              client.getInputStream()
                  .read();
            } catch (IOException | InterruptedException ended) {
              NoOp.ignore(ended);
            }
          });
      warming.join();
    }
  }

  private static void awaitNoIdleReaper() throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(IDLE_REAPER_MILLIS);
    while (System.nanoTime() < deadline && Thread.getAllStackTraces()
        .keySet()
        .stream()
        .anyMatch(thread -> thread.getName()
            .equals("process reaper"))) {
      Thread.sleep(POLL_MILLIS);
    }
  }

  private static String descriptorKinds() throws IOException {
    SandboxExecResult listed = TestProcesses.run(List.of("lsof", "-n", "-P", "-p", String.valueOf(ProcessHandle.current()
        .pid())));
    Map<String, Long> kinds = listed.output()
        .lines()
        .skip(1)
        .map(line -> line.split("\\s+"))
        .filter(fields -> fields.length > 4)
        .collect(Collectors.groupingBy(fields -> fields[4], TreeMap::new, Collectors.counting()));
    return kinds.toString();
  }

  private static BridgeChildren bridgeChildren(Path directory, String past, long waitMillis, List<String> diagnostics)
      throws Exception {
    Path root = directory.toRealPath();
    Path workspace = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    Path probe = writeProbe(workspace, BRIDGE_PROBE);
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
        .launch(request(workspace, logFile, List.of("/usr/bin/python3", probe.toString(), past, workspace.toString())))) {
      awaitLine(logFile, "READY");
      final long base = socats(process);
      Files.writeString(workspace.resolve("open"), "go");
      final String answer = awaitLine(logFile, "PAST ");
      final long during = socats(process);
      final List<String> bridge = bridgeArguments(process);
      Files.writeString(workspace.resolve("end"), "go");
      awaitLine(logFile, "ENDED");
      long ended = System.nanoTime();
      long deadline = ended + TimeUnit.MILLISECONDS.toNanos(waitMillis);
      while (socats(process) != base + BOUND && System.nanoTime() < deadline) {
        Thread.sleep(POLL_MILLIS);
      }
      long endedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - ended);
      long after = socats(process);
      Files.writeString(workspace.resolve("done"), "go");
      return new BridgeChildren(answer, base, during, after, endedMillis, bridge);
    }
  }

  private static long socats(SandboxedProcess process) {
    return ProcessHandle.of(process.pid())
        .map(ProcessHandle::descendants)
        .orElseThrow()
        .filter(each -> "socat".equals(commandName(each.pid())))
        .count();
  }

  private static List<String> bridgeArguments(SandboxedProcess process) {
    String listening = "TCP-LISTEN:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT;
    return ProcessHandle.of(process.pid())
        .map(ProcessHandle::descendants)
        .orElseThrow()
        .filter(each -> "socat".equals(commandName(each.pid())))
        .map(each -> commandLine(each.pid()))
        .filter(arguments -> arguments.stream()
            .anyMatch(argument -> argument.startsWith(listening)))
        .findFirst()
        .orElse(List.of());
  }

  private static List<String> commandLine(long pid) {
    try {
      String arguments = Files.readString(Path.of("/proc", String.valueOf(pid), "cmdline"), StandardCharsets.ISO_8859_1);
      return List.of(arguments.split("\0"));
    } catch (IOException gone) {
      return List.of();
    }
  }

  private static String commandName(long pid) {
    try {
      String name = Files.readString(Path.of("/proc", String.valueOf(pid), "comm"));
      return name.strip();
    } catch (IOException gone) {
      return "";
    }
  }

  private static SandboxLaunchRequest request(Path workspace, Path logFile, List<String> command) {
    return SandboxLaunchRequest.command(command)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "workspace", AccessKind.READ, AccessKind.WRITE))
        .logFile(logFile.toFile())
        .limits(new SandboxLimits(BOUND))
        .build();
  }

  private static SandboxLaunchRequest controlPlaneRequest(Path workspace, Path logFile, SandboxLimits limits) {
    String payload = "socat TCP-LISTEN:" + SANDBOX_CONTROL_PLANE_PORT + ",bind=127.0.0.1,reuseaddr,backlog="
        + SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS + ",fork EXEC:/bin/cat &"
        + " echo " + LISTENER_MARKER + "; sleep 300";
    return SandboxLaunchRequest.command("/bin/sh", "-c", payload)
        .sandboxRoot(workspace)
        .logFile(logFile.toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + SANDBOX_CONTROL_PLANE_PORT))
        .limits(limits)
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "workspace", AccessKind.READ, AccessKind.WRITE))
        .build();
  }

  private static void sample(AtomicBoolean sampling, AtomicLong mostDescriptors, AtomicLong mostThreads) {
    UnixOperatingSystemMXBean descriptors = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    while (sampling.get()) {
      mostDescriptors.accumulateAndGet(descriptors.getOpenFileDescriptorCount(), Math::max);
      mostThreads.accumulateAndGet(threads.getThreadCount(), Math::max);
      try {
        Thread.sleep(SAMPLE_MILLIS);
      } catch (InterruptedException stopped) {
        return;
      }
    }
  }

  private static Socket openedRequest(URI controlPlane, String line) throws IOException {
    Socket socket = new Socket();
    socket.connect(new InetSocketAddress(controlPlane.getHost(), controlPlane.getPort()), SOCKET_TIMEOUT_MILLIS);
    OutputStream out = socket.getOutputStream();
    String framed = line + "\n";
    out.write(framed.getBytes(StandardCharsets.UTF_8));
    out.flush();
    return socket;
  }

  private static Socket heldRequest(URI controlPlane, String line) throws IOException {
    Socket socket = openedRequest(controlPlane, line);
    socket.setSoTimeout(SOCKET_TIMEOUT_MILLIS);
    BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
    String echoed = reader.readLine();
    if (!line.equals(echoed)) {
      socket.close();
      throw new IllegalStateException("the control plane did not echo " + line + ", it answered " + echoed);
    }
    return socket;
  }

  private static Path writeProbe(Path workspace, String script) throws IOException {
    return Files.writeString(workspace.resolve("probe.py"), script);
  }

  private static String awaitLine(Path logFile, String prefix) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (System.nanoTime() < deadline) {
      Optional<String> line = Files.readString(logFile)
          .lines()
          .filter(each -> each.startsWith(prefix))
          .findFirst();
      if (line.isPresent()) {
        return line.get();
      }
      Thread.sleep(POLL_MILLIS);
    }
    throw new IllegalStateException("the payload never wrote " + prefix + ", log: " + Files.readString(logFile));
  }

  private static void connectQuietly(SocketChannel channel, Path socket) {
    try {
      channel.connect(UnixDomainSocketAddress.of(socket));
    } catch (IOException refused) {
      NoOp.ignore(refused);
    }
  }
}
