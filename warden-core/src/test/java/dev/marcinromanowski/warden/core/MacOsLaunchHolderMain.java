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
  static final String SURVIVOR_SLEEP = "survivor-sleep";
  static final String SURVIVOR_IGNORING = "survivor-ignoring";
  static final String SURVIVOR_SETSID = "survivor-setsid";
  static final String ROOT_PID = "root.pid";
  static final String CHILD_PID = "child.pid";
  static final String SETSID_SCRIPT = "setsid.pl";
  static final String SETSID_CHILD = "use POSIX (); $SIG{HUP} = $SIG{TERM} = $SIG{INT} = 'IGNORE'; my $child = fork();"
      + " die \"fork: $!\" unless defined $child; exit 0 if $child; POSIX::setsid() or die \"setsid: $!\";"
      + " open(my $out, '>', 'child.pid.partial') or die; print $out $$; close($out); rename('child.pid.partial', 'child.pid')"
      + " or die; sleep 600";
  static final String SURVIVOR_CONNECTS = "survivor-connects";
  static final String SURVIVOR_CHAIN = "survivor-chain";
  static final String FILLS_ITS_SOCKET_DIRECTORY = "fills-its-socket-directory";
  static final String CONNECTS_SCRIPT = "connects.pl";
  static final String CHAIN_SCRIPT = "chain.pl";
  static final String FILL_SCRIPT = "fill.pl";
  static final String CHAIN_STARTED = "chain.started";
  static final String CHAIN_STOP = "chain.stop";
  static final String CHAIN_BEAT = "chain.beat";
  static final String FILLED = "filled";
  static final int FILL_COUNT = 4096;
  static final String CONNECTS_CHILD =
      """
      use POSIX ();
      use Socket;
      $SIG{HUP} = $SIG{TERM} = $SIG{INT} = 'IGNORE';
      sub publish {
        my ($name, $text) = @_;
        open(my $out, '>', "$name.partial") or die "open $name: $!";
        print $out $text;
        close($out);
        rename("$name.partial", $name) or die "rename $name: $!";
      }
      my $child = fork();
      die "fork: $!" unless defined $child;
      exit 0 if $child;
      POSIX::setsid() or die "setsid: $!";
      publish('child.pid', $$);
      my $end = time + 600;
      while (time < $end) {
        for my $request (glob('connect-*.port')) {
          open(my $in, '<', $request) or next;
          my $port = <$in>;
          close($in);
          unlink($request) or next;
          chomp($port);
          socket(my $client, PF_INET, SOCK_STREAM, 0) or die "socket: $!";
          my $answer = connect($client, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) ? 0 : $! + 0;
          close($client);
          (my $name = $request) =~ s/\\.port\\z/.answer/;
          publish($name, $answer);
        }
        select(undef, undef, undef, 0.01);
      }
      """;
  static final String CHAIN_CHILD =
      """
      use POSIX ();
      $SIG{HUP} = $SIG{TERM} = $SIG{INT} = 'IGNORE';
      my $child = fork();
      die "fork: $!" unless defined $child;
      exit 0 if $child;
      POSIX::setsid() or die "setsid: $!";
      open(my $out, '>', 'chain.started.partial') or die "open: $!";
      print $out $$;
      close($out);
      rename('chain.started.partial', 'chain.started') or die "rename: $!";
      my $hop = 0;
      my $end = time + 300;
      while (time < $end && !-e 'chain.stop') {
        select(undef, undef, undef, 0.001);
        my $next = fork();
        next unless defined $next;
        exit 0 if $next;
        POSIX::setsid();
        $hop++;
        open(my $beat, '>', "chain.beat.$$") or next;
        print $beat $hop;
        close($beat);
        rename("chain.beat.$$", 'chain.beat');
      }
      """;
  static final String FILL_PAYLOAD =
      """
      use Socket;
      my ($count) = @ARGV;
      my $directory = $ENV{WARDEN_SOCKET_DIR} or die "no WARDEN_SOCKET_DIR";
      opendir(my $workspace, '.') or die "opendir: $!";
      my $bound = 0;
      my $failure = 'none';
      chdir($directory) or $failure = "chdir: $!";
      for my $index (1 .. ($failure eq 'none' ? $count : 0)) {
        socket(my $server, PF_UNIX, SOCK_STREAM, 0) or do { $failure = "socket $index: $!"; last };
        bind($server, pack_sockaddr_un("f$index")) or do { $failure = "bind $index: $!"; last };
        close($server);
        $bound++;
      }
      chdir($workspace) or die "chdir back: $!";
      open(my $out, '>', 'filled.partial') or die "open: $!";
      print $out "$bound\\n$failure\\n";
      close($out);
      rename('filled.partial', 'filled') or die "rename: $!";
      exec('/bin/sleep', '600');
      """;
  static final String KILLED_BEFORE_THE_LINE = "killed-before-the-line";
  static final String RETIRED_KEEPER = "retired-keeper";
  static final String CLOSES = "closes";
  static final String UNCONFIRMED_ONCE = "unconfirmed-once";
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
  static final String SINK_EXITS_ON_ANY_LINE = "sink-exits-on-any-line";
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
      case SINK_EXITS_ON_ANY_LINE -> services.payloadEnds(end -> new PausingPayloadEnd(end, PROXY_LINE_WINDOW));
      case UNCONFIRMED_ONCE -> services.payloadEnds(end -> TestPayloadEnds.unconfirmedFor(end, 1));
      default -> services;
    };
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), sink(root, mode),
        SeatbeltServiceGrants.DECIDED, new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS, ProxyLaunchSettings.ofThisMachine(),
        services);
    SandboxedProcess payload = launcher.launch(requestOf(root, mode, controlPlane));
    Path session = onlySession(root);
    write(protocol, "ready " + session + " " + payload.pid());
    if (mode.equals(LAUNCHED) || mode.equals(KILLED_BEFORE_THE_LINE) || mode.equals(TERMINATED) || mode.startsWith("survivor-")
        || mode.equals(FILLS_ITS_SOCKET_DIRECTORY)) {
      parkForever();
    }
    keeper.set(keeperOf(session));
    awaitGo(root.resolve(GO));
    switch (mode) {
      case EXITS, SINK_EXITS_ON_A_HOOK_LINE, SINK_EXITS_ON_ANY_LINE, EMBEDDED_PROCESS_EXITS, EXITS_WITH_A_TERM_IGNORING_PAYLOAD ->
          exit(root);
      case EXITS_WHILE_A_CLOSE_STICKS -> {
        Thread.ofPlatform()
            .daemon()
            .start(payload::close);
        awaitGo(root.resolve(STUCK));
        exit(root);
      }
      case LAUNCHES_IN_A_HOOK_WITH_A_SESSION -> launchInaHookAndExit(root, launcher, root.resolve(HOOK_LAUNCH + "-protocol"));
      case UNCONFIRMED_ONCE -> write(root.resolve(CLOSED), CLOSED + " " + closedOnce(payload));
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

  private static String closedOnce(SandboxedProcess payload) {
    try {
      payload.close();
      return "returned";
    } catch (RuntimeException unconfirmed) {
      return unconfirmed.getClass()
          .getSimpleName();
    }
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
        case SINK_EXITS_ON_ANY_LINE -> true;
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
      case SINK_EXITS_ON_ANY_LINE -> request(root, controlPlane, "while :; do /usr/bin/curl -s -o /dev/null http://denied.invalid/;"
          + " /bin/sleep 0.05; done", shortlyWaited());
      case EMBEDDED_PROCESS_EXITS -> embedded(root, controlPlane);
      case SURVIVOR_SLEEP -> request(root, controlPlane, rootPidWritten() + " && exec /bin/sleep 600", SandboxTimeouts.defaults());
      case SURVIVOR_IGNORING -> request(root, controlPlane, "trap '' HUP TERM INT && " + rootPidWritten() + " && exec /bin/sleep 600",
          SandboxTimeouts.defaults());
      case SURVIVOR_SETSID -> scripted(root, controlPlane, SETSID_SCRIPT, SETSID_CHILD, "");
      case SURVIVOR_CONNECTS -> scripted(root, controlPlane, CONNECTS_SCRIPT, CONNECTS_CHILD, "");
      case SURVIVOR_CHAIN -> scripted(root, controlPlane, CHAIN_SCRIPT, CHAIN_CHILD, "");
      case FILLS_ITS_SOCKET_DIRECTORY -> scripted(root, controlPlane, FILL_SCRIPT, FILL_PAYLOAD, " " + FILL_COUNT);
      case EXITS_WITH_A_TERM_IGNORING_PAYLOAD -> request(root, controlPlane, "trap '' TERM; exec /bin/sleep 600", shortlyWaited()
          .withGracefulShutdown(LONG_GRACE));
      case EXITS, TERMINATED, EXITS_WHILE_A_CLOSE_STICKS, LAUNCHES_IN_A_HOOK_WITH_A_SESSION, SINK_EXITS_IN_A_CLOSE,
           SINK_EXITS_ON_A_HOOK_LINE ->
          request(root, controlPlane, "exec /bin/sleep 600", shortlyWaited());
      default -> request(root, controlPlane);
    };
  }

  private static SandboxLaunchRequest scripted(Path root, int controlPlane, String name, String script, String arguments)
      throws IOException {
    Path workspace = Files.createDirectories(root.resolve("workspace"));
    Files.writeString(workspace.resolve(name), script);
    return request(root, controlPlane, rootPidWritten() + " && exec /usr/bin/perl " + name + arguments,
        SandboxTimeouts.defaults());
  }

  private static String rootPidWritten() {
    return "echo $$ > " + ROOT_PID + ".partial && /bin/mv " + ROOT_PID + ".partial " + ROOT_PID;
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
    Path directory = TestSessionRoots.newSession(root, acl)
        .path();
    MacOsSessionOwner owner = TestOwners.create(directory, acl, MacOsNativeProcessAccess::open, timeouts,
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
