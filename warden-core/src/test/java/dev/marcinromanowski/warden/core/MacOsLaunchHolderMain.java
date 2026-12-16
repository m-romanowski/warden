package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import java.util.stream.Stream;

final class MacOsLaunchHolderMain {

  static final String LAUNCHED = "launched";
  static final String KILLED_BEFORE_THE_LINE = "killed-before-the-line";
  static final String RETIRED_KEEPER = "retired-keeper";
  static final String CLOSES = "closes";
  static final String HALTS_IN_THE_STOP = "halts-in-the-stop";
  static final String HALTS_AFTER_THE_CONFIRM = "halts-after-the-confirm";
  static final String HALTS_AFTER_THE_KEEPER_KILL = "halts-after-the-keeper-kill";
  static final String GO = "go";
  static final String CLOSED = "closed";
  static final String HALTED = "halted";
  static final int HALTED_IN_THE_STOP = 71;
  static final int HALTED_AFTER_THE_CONFIRM = 72;
  static final int HALTED_AFTER_THE_KEEPER_KILL = 73;
  static final String EXITS = "exits";
  static final String TERMINATED = "terminated";
  static final String EXITS_WHILE_A_CLOSE_STICKS = "exits-while-a-close-sticks";
  static final String EXITS_WHILE_THE_ENROLL_WAITS = "exits-while-the-enroll-waits";
  static final String LAUNCHES_IN_A_HOOK = "launches-in-a-hook";
  static final String LAUNCHES_IN_A_HOOK_WITH_A_SESSION = "launches-in-a-hook-with-a-session";
  static final String SINK_EXITS_IN_A_CLOSE = "sink-exits-in-a-close";
  static final String SINK_EXITS_ON_A_HOOK_LINE = "sink-exits-on-a-hook-line";
  static final String SINK_EXITS_ON_A_PROXY_LINE = "sink-exits-on-a-proxy-line";
  static final String EMBEDDED_PROCESS_EXITS = "embedded-process-exits";
  static final String EXITS_WITH_A_TERM_IGNORING_PAYLOAD = "exits-with-a-term-ignoring-payload";
  static final String EXITING = "exiting";
  static final String STUCK = "stuck";
  static final String BORN = "born";
  static final String HOOK_LAUNCH = "hook-launch";
  static final String SINK_REACHED = "sink-reached";
  static final String PROCESS_CALLED = "process-called";
  static final String RAN = "ran";
  static final Duration SHORT_SHUTDOWN_WAIT = Duration.ofSeconds(1);
  static final String STOP_FAILED = "failed, and its end was confirmed";
  private static final Duration HOOK_LAUNCH_DELAY = Duration.ofSeconds(1);
  private static final Duration LONG_GRACE = Duration.ofSeconds(60);
  private static final Duration PROXY_LINE_WINDOW = Duration.ofMillis(500);
  private static volatile boolean exiting;
  private static final long IDLE_TIMEOUT_MILLIS = 1234L;
  private static final Duration GO_LIMIT = Duration.ofSeconds(90);
  private static final long POLL_NANOS = 20_000_000L;

  private MacOsLaunchHolderMain() {}

  public static void main(String[] args) throws Exception {
    Path root = Path.of(args[0]);
    Path protocol = Path.of(args[1]);
    String mode = args[2];
    final int controlPlane = Integer.parseInt(args[3]);
    if (mode.equals(RETIRED_KEEPER)) {
      write(protocol, "ready " + retiredWithItsKeeper(root));
      parkForever();
    }
    if (mode.equals(LAUNCHES_IN_A_HOOK)) {
      launchInaHookAndExit(root, launcher(MacOsLaunchServices.defaults()
          .rootedAt(root), new KernelSeatbeltLaunchHost()), protocol);
    }
    if (mode.equals(EXITS_WHILE_THE_ENROLL_WAITS)) {
      exitWhileTheEnrollWaits(root, protocol);
    }
    AtomicInteger keeper = new AtomicInteger();
    Path halted = root.resolve(HALTED);
    MacOsLaunchServices services = MacOsLaunchServices.defaults()
        .rootedAt(root);
    services = switch (mode) {
      case KILLED_BEFORE_THE_LINE -> services.afterPortKeeperSpawn(() -> killThisJvm(root, protocol));
      case HALTS_IN_THE_STOP -> services.payloadEnds(end -> new HaltingPayloadEnd(end, halted, true));
      case HALTS_AFTER_THE_CONFIRM -> services.payloadEnds(end -> new HaltingPayloadEnd(end, halted, false));
      case HALTS_AFTER_THE_KEEPER_KILL -> services.portKeepers(MacOsLaunchKeeperEnforcementTest.HaltingPortKeeperKernel.keepers(keeper,
          halted, HALTED_AFTER_THE_KEEPER_KILL));
      case EXITS_WHILE_A_CLOSE_STICKS -> services.payloadEnds(end -> new StickingPayloadEnd(end, root.resolve(STUCK)));
      case SINK_EXITS_IN_A_CLOSE, SINK_EXITS_ON_A_HOOK_LINE -> services.payloadEnds(StopFailingPayloadEnd::new);
      case SINK_EXITS_ON_A_PROXY_LINE -> services.payloadEnds(end -> new PausingPayloadEnd(end, PROXY_LINE_WINDOW));
      default -> services;
    };
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), sink(root, mode),
        SeatbeltServiceGrants.DECIDED, new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS, ProxyLaunchSettings.ofThisMachine(),
        services);
    SandboxedProcess payload = launcher.launch(requestOf(root, mode, controlPlane));
    Path session = onlySession(root);
    write(protocol, "ready " + session + " " + payload.pid());
    if (mode.equals(LAUNCHED) || mode.equals(KILLED_BEFORE_THE_LINE) || mode.equals(TERMINATED)) {
      parkForever();
    }
    keeper.set(keeperOf(session));
    awaitGo(root.resolve(GO));
    switch (mode) {
      case EXITS, SINK_EXITS_ON_A_HOOK_LINE, SINK_EXITS_ON_A_PROXY_LINE, EMBEDDED_PROCESS_EXITS, EXITS_WITH_A_TERM_IGNORING_PAYLOAD ->
          exit(root);
      case EXITS_WHILE_A_CLOSE_STICKS -> {
        Thread.ofPlatform()
            .daemon()
            .start(payload::close);
        awaitGo(root.resolve(STUCK));
        exit(root);
      }
      case LAUNCHES_IN_A_HOOK_WITH_A_SESSION -> launchInaHookAndExit(root, launcher, root.resolve(HOOK_LAUNCH + "-protocol"));
      case SINK_EXITS_IN_A_CLOSE -> {
        exiting = true;
        payload.close();
        write(root.resolve(CLOSED), CLOSED + " " + session);
      }
      default -> {
        payload.close();
        write(root.resolve(CLOSED), CLOSED + " " + session);
      }
    }
    parkForever();
  }

  private static void exit(Path root) {
    exiting = true;
    write(root.resolve(EXITING), EXITING + " " + System.nanoTime());
    System.exit(0);
  }

  private static Consumer<String> sink(Path root, String mode) {
    return line -> {
      System.out.println(line);
      boolean exitsHere = switch (mode) {
        case SINK_EXITS_IN_A_CLOSE, SINK_EXITS_ON_A_HOOK_LINE -> line.contains(STOP_FAILED);
        case SINK_EXITS_ON_A_PROXY_LINE -> true;
        default -> false;
      };
      if (!exiting || !exitsHere) {
        return;
      }
      write(root.resolve(SINK_REACHED), SINK_REACHED + " " + Thread.currentThread()
          .getName());
      if (mode.equals(SINK_EXITS_IN_A_CLOSE)) {
        write(root.resolve(EXITING), EXITING + " " + System.nanoTime());
      }
      System.exit(3);
    };
  }

  private static SandboxLaunchRequest requestOf(Path root, String mode, int controlPlane) throws IOException {
    return switch (mode) {
      case SINK_EXITS_ON_A_PROXY_LINE -> request(root, controlPlane, "while :; do /usr/bin/curl -s -o /dev/null http://denied.invalid/;"
          + " /bin/sleep 0.05; done", shortlyWaited());
      case EMBEDDED_PROCESS_EXITS -> embedded(root, controlPlane);
      case EXITS_WITH_A_TERM_IGNORING_PAYLOAD -> request(root, controlPlane, "trap '' TERM; exec /bin/sleep 600", shortlyWaited()
          .withGracefulShutdown(LONG_GRACE));
      case EXITS, TERMINATED, EXITS_WHILE_A_CLOSE_STICKS, LAUNCHES_IN_A_HOOK_WITH_A_SESSION, SINK_EXITS_IN_A_CLOSE,
           SINK_EXITS_ON_A_HOOK_LINE ->
          request(root, controlPlane, "exec /bin/sleep 600", shortlyWaited());
      default -> request(root, controlPlane);
    };
  }

  private static SandboxTimeouts shortlyWaited() {
    return SandboxTimeouts.defaults()
        .withShutdownWait(SHORT_SHUTDOWN_WAIT);
  }

  private static OsSandboxedProcessLauncher launcher(MacOsLaunchServices services, SeatbeltLaunchHost host) {
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), System.out::println, SeatbeltServiceGrants.DECIDED, host,
        HostToolFacts.ON_MACOS, ProxyLaunchSettings.ofThisMachine(), services);
  }

  private static void launchInaHookAndExit(Path root, OsSandboxedProcessLauncher launcher, Path protocol) throws IOException {
    SandboxLaunchRequest late = request(root.resolve("late"), 0, "echo ran > " + RAN + "; exec /bin/sleep 600", shortlyWaited());
    Runtime.getRuntime()
        .addShutdownHook(Thread.ofPlatform()
            .name("consumer-launching-hook")
            .unstarted(() -> {
              pause(HOOK_LAUNCH_DELAY);
              String outcome;
              try {
                SandboxedProcess launched = launcher.launch(late);
                outcome = "launched " + launched.pid();
              } catch (RuntimeException refused) {
                outcome = refused.getClass()
                    .getSimpleName() + " suppressed " + refused.getSuppressed().length + " interrupted " + Thread.currentThread()
                    .isInterrupted() + ": " + refused.getMessage();
              }
              write(root.resolve(HOOK_LAUNCH), outcome);
            }));
    write(protocol, "hooked");
    exit(root);
  }

  private static void exitWhileTheEnrollWaits(Path root, Path protocol) {
    EnrollHoldingHost host = new EnrollHoldingHost(root.resolve(BORN));
    OsSandboxedProcessLauncher launcher = launcher(MacOsLaunchServices.defaults()
        .rootedAt(root), host);
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          try {
            launcher.launch(request(root, 0, "echo ran > " + RAN + "; exec /bin/sleep 600", shortlyWaited()));
          } catch (IOException | RuntimeException failed) {
            System.out.println("the held launch failed: " + failed);
          }
        });
    awaitGo(root.resolve(BORN));
    write(protocol, "ready " + onlySession(root));
    awaitGo(root.resolve(GO));
    exit(root);
  }

  private static SandboxLaunchRequest embedded(Path root, int controlPlane) throws IOException {
    Path workspace = Files.createDirectories(root.resolve("workspace"));
    return requestBuilder(workspace, controlPlane, "exec /bin/sleep 600", shortlyWaited())
        .embeddedTerminal(launch -> exitingRunner(root, launch))
        .build();
  }

  private static Process exitingRunner(Path root, EmbeddedTerminalLaunch launch) throws IOException {
    List<String> arguments = new ArrayList<>(List.of(MacOsEmbeddedFifoLeakEnforcementTest.PYTHON, "-I", "-c",
        MacOsEmbeddedFifoLeakEnforcementTest.RUNNER, root.toString(), "runner", launch.workingDirectory() == null ? ""
            : launch.workingDirectory()
            .toString()));
    arguments.addAll(launch.command());
    ProcessBuilder builder = TestProcesses.builder(arguments)
        .redirectErrorStream(true)
        .redirectOutput(root.resolve("runner.log")
            .toFile());
    builder.environment()
        .clear();
    builder.environment()
        .putAll(launch.environment());
    Process runner = TestProcesses.startBuilder(builder);
    awaitGo(root.resolve("runner.leader"));
    long leader = Long.parseLong(Files.readString(root.resolve("runner.leader"))
        .strip());
    if (leader <= 1) {
      throw new IOException("the PTY runner published leader pid " + leader);
    }
    return new ExitingProcess(new EmbeddedTerminalProcess(runner, leader), root.resolve(PROCESS_CALLED));
  }

  static boolean exiting() {
    return exiting;
  }

  private static void pause(Duration delay) {
    MonotonicDeadline deadline = MonotonicDeadline.after(delay);
    while (deadline.ahead()) {
      LockSupport.parkNanos(deadline.remaining()
          .toNanos());
    }
  }

  private static int keeperOf(Path session) throws IOException {
    Path file = session.resolve(MacOsSessionMetadata.FILE_NAME);
    MacOsSessionMetadata record = MacOsSessionMetadata.decode(session, Files.readAllBytes(file), new MacOsDirectoryAcl());
    int pid = record.portKeeper()
        .orElseThrow()
        .pid();
    if (pid <= 1) {
      throw new IllegalStateException("the record of " + session + " names keeper pid " + pid);
    }
    return pid;
  }

  static void halt(Path halted, String line, int status) {
    write(halted, line);
    Runtime.getRuntime()
        .halt(status);
  }

  private static void awaitGo(Path go) {
    MonotonicDeadline deadline = MonotonicDeadline.after(GO_LIMIT);
    while (!Files.exists(go)) {
      if (!deadline.ahead()) {
        throw new IllegalStateException("no " + go + " within " + GO_LIMIT);
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
  }

  private static Path retiredWithItsKeeper(Path root) throws IOException {
    DirectoryAcl acl = new MacOsDirectoryAcl();
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    Path directory = LauncherSessionDirectory.create(root, acl)
        .path();
    MacOsSessionOwner owner = MacOsSessionOwner.create(directory, acl, MacOsNativeProcessAccess::open, timeouts,
        System.out::println);
    ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(),
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS);
    TestSessionTarget target = new TestSessionTarget(owner, hold.adopt(), directory);
    MacOsPortKeeper.onThisHost(timeouts, SessionOutbox.handedOver(System.out::println, timeouts))
        .spawn(target);
    MacOsSessionOwner.retire(TestEndProofs.confirmed(target));
    return directory;
  }

  private static void parkForever() {
    while (true) {
      LockSupport.park();
    }
  }

  static SandboxLaunchRequest request(Path root, int controlPlane) throws IOException {
    return request(root, controlPlane, "exec /bin/sleep 600", SandboxTimeouts.defaults());
  }

  static SandboxLaunchRequest request(Path root, int controlPlane, String script, SandboxTimeouts timeouts) throws IOException {
    Path workspace = Files.createDirectories(root.resolve("workspace"));
    return requestBuilder(workspace, controlPlane, script, timeouts)
        .logFile(workspace.resolve("holder.log")
            .toFile())
        .build();
  }

  private static SandboxLaunchRequestBuilder requestBuilder(Path workspace, int controlPlane, String script, SandboxTimeouts timeouts) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .timeouts(timeouts)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "holder rows", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE));
    if (controlPlane > 0) {
      builder.controlPlaneHint(URI.create("http://127.0.0.1:" + controlPlane + "/"));
    }
    return builder;
  }

  private static void killThisJvm(Path root, Path protocol) {
    long own = ProcessHandle.current()
        .pid();
    if (own <= 1) {
      throw new IllegalStateException("this JVM reads its own pid as " + own);
    }
    write(protocol, "spawned " + onlySession(root));
    try {
      TestProcesses.run(List.of("/bin/kill", "-KILL", Long.toString(own)));
    } catch (IOException unstarted) {
      throw new UncheckedIOException(unstarted);
    }
    parkForever();
  }

  private static Path onlySession(Path root) {
    try (Stream<Path> entries = Files.list(root.resolve(LauncherSessionDirectory.NAME))) {
      List<Path> sessions = entries.filter(Files::isDirectory)
          .toList();
      if (sessions.size() != 1) {
        throw new IllegalStateException("expected one session under " + root + ", found " + sessions);
      }
      return sessions.getFirst();
    } catch (IOException unlisted) {
      throw new UncheckedIOException(unlisted);
    }
  }

  static void write(Path protocol, String line) {
    try {
      Files.writeString(protocol, line + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    } catch (IOException unwritten) {
      throw new UncheckedIOException(unwritten);
    }
  }

  private static final class HaltingPayloadEnd implements MacOsPayloadEnd {

    private final MacOsPayloadEnd delegate;
    private final Path halted;
    private final boolean inTheStop;

    private HaltingPayloadEnd(MacOsPayloadEnd delegate, Path halted, boolean inTheStop) {
      this.delegate = delegate;
      this.halted = halted;
      this.inTheStop = inTheStop;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      if (inTheStop) {
        halt(halted, "halted in the stop " + mode, HALTED_IN_THE_STOP);
      }
      delegate.stop(mode, deadlineNanos);
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return delegate.forceEnd(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      EndProof proof = delegate.confirm(deadlineNanos);
      if (!inTheStop) {
        halt(halted, "halted after the confirm returned " + proof.getClass()
            .getSimpleName(), HALTED_AFTER_THE_CONFIRM);
      }
      return proof;
    }

    @Override
    public boolean ended() {
      return delegate.ended();
    }
  }

  private static final class StickingPayloadEnd implements MacOsPayloadEnd {

    private final MacOsPayloadEnd delegate;
    private final Path stuck;

    private StickingPayloadEnd(MacOsPayloadEnd delegate, Path stuck) {
      this.delegate = delegate;
      this.stuck = stuck;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      if (mode == StopMode.GRACEFUL) {
        write(stuck, STUCK + " " + Thread.currentThread()
            .getName());
        parkForever();
      }
      delegate.stop(mode, deadlineNanos);
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return delegate.forceEnd(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      return delegate.confirm(deadlineNanos);
    }

    @Override
    public boolean ended() {
      return delegate.ended();
    }
  }

  private static final class PausingPayloadEnd implements MacOsPayloadEnd {

    private final MacOsPayloadEnd delegate;
    private final Duration pause;

    private PausingPayloadEnd(MacOsPayloadEnd delegate, Duration pause) {
      this.delegate = delegate;
      this.pause = pause;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      if (mode == StopMode.FORCED) {
        pause(pause);
      }
      delegate.stop(mode, deadlineNanos);
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return delegate.forceEnd(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      return delegate.confirm(deadlineNanos);
    }

    @Override
    public boolean ended() {
      return delegate.ended();
    }
  }

  private static final class StopFailingPayloadEnd implements MacOsPayloadEnd {

    private final MacOsPayloadEnd delegate;

    private StopFailingPayloadEnd(MacOsPayloadEnd delegate) {
      this.delegate = delegate;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      delegate.stop(mode, deadlineNanos);
      throw new IllegalStateException("the holder's stop fails after it stopped");
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return delegate.forceEnd(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      return delegate.confirm(deadlineNanos);
    }

    @Override
    public boolean ended() {
      return delegate.ended();
    }
  }

  private static final class EnrollHoldingHost implements SeatbeltLaunchHost {

    private final KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
    private final Path born;

    private EnrollHoldingHost(Path born) {
      this.born = born;
    }

    @Override
    public void refuseWhereForbidden(Path sandboxExec) {
      kernel.refuseWhereForbidden(sandboxExec);
    }

    @Override
    public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
        LongConsumer enrollRoot) {
      return kernel.start(request, wrappedCommand, proxyUrl, socketDirectory, pid -> {
        write(born, BORN + " " + pid);
        parkForever();
      });
    }

    @Override
    public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
      return kernel.portListeners(timeouts, netstat);
    }
  }
}
