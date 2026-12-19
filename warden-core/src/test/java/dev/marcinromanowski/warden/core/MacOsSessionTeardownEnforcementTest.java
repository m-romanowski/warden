package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionTeardownEnforcementTest {

  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final int ADDRESS_IN_USE = -48;
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(60);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  private static final String OTHER_PROCESS_LOCK =
      "open(F,'+<',$ARGV[0]) or die; print flock(F,LOCK_EX|LOCK_NB) ? 'GOT' : 'BUSY '.($!+0)";
  private static final String STARTED = "sandboxed process started pid=";
  private static final String ENDED = "gone|Z.*";
  private static final String MARKER = "m-[0-9a-f]{32}";
  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(200));
  private static final SandboxTimeouts LONG_GRACE = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofSeconds(20));
  private static final Duration GUARD_LIMIT = SandboxTimeouts.DEFAULT_BIND_GUARD_POLL_INTERVAL
      .plus(SandboxTimeouts.DEFAULT_BIND_GUARD_QUERY_TIMEOUT)
      .multipliedBy(2);
  private static final String NON_LOOPBACK = "is bound to a non-loopback address";
  private static final String LISTEN_AT_THE_TRIGGER = "exit 0 if fork; POSIX::setsid(); exit 0 if fork; alarm 120; $| = 1;"
      + " select(undef, undef, undef, 0.01) until getppid() == 1;"
      + " open(my $p, q(>), q(child.pid.partial)) or die; print $p qq($$\\n); close $p; rename(q(child.pid.partial), q(child.pid));"
      + " select(undef, undef, undef, 0.05) until -e q(listen.now);" + " my $s = IO::Socket::INET->new(LocalAddr => $ARGV[1],"
      + " LocalPort => $ARGV[0], Listen => 5, ReuseAddr => 1, ReusePort => 1); open(my $o, q(>), q(child.out.partial)) or die;"
      + " print $o ($s ? qq(listening $$) : qq(bind failed $!)), qq(\\n); close $o; rename(q(child.out.partial), q(child.out));"
      + " exit 1 unless $s; while (my $c = $s->accept) { print $c qq(peer\\n); close $c } sleep 300";
  private static final String ALIVE_AT_THE_TRIGGER = "alive at listen.now";
  private static final String ENDED_BEFORE_THE_TRIGGER = "the grandchild ended before listen.now";
  private static final String LISTEN_AT_THE_TERM = "alarm 120; $| = 1; my $term = 0; $SIG{TERM} = sub { $term = 1 };"
      + " open(my $p, q(>), q(child.pid.partial)) or die; print $p qq($$\\n); close $p; rename(q(child.pid.partial), q(child.pid));"
      + " select(undef, undef, undef, 0.05) until $term; my $s = IO::Socket::INET->new(LocalAddr => $ARGV[1],"
      + " LocalPort => $ARGV[0], Listen => 5, ReuseAddr => 1, ReusePort => 1); open(my $o, q(>), q(child.out.partial)) or die;"
      + " print $o ($s ? qq(listening $$) : qq(bind failed $!)), qq(\\n); close $o; rename(q(child.out.partial), q(child.out));"
      + " exit 1 unless $s; while (1) { my $c = $s->accept or next; print $c qq(peer\\n); close $c }";

  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();

  @TempDir
  private Path temporary;

  @Test
  void endUnconfirmedOnceKeepsTheDirectoryTheLeaseAndThePortAndTheSecondCloseFreesThem() throws Exception {
    final List<Long> keepersBefore = TestPortKeepers.listed();
    Path root = sessionRoot();
    SandboxedProcess process = MacOsLaunchers.withPayloadEnds(lines::add, root, end -> TestPayloadEnds.unconfirmedFor(end, 1),
            MacOsPortKeeper::onThisHost)
        .launch(request("exec /bin/sleep 60"));
    try {
      Path directory = onlySession(root);
      int port = proxyPort();
      final long keeper = TestPortKeepers.recordedIn(directory);
      final List<Long> listedWhileItLives = TestPortKeepers.listed();

      Throwable first = catchThrowable(process::close);

      assertThat(keeper)
          .isGreaterThan(1);
      assertThat(listedWhileItLives)
          .contains(keeper);
      assertThat(first)
          .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.reason())
              .isEqualTo(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED));
      assertThat(directory)
          .isDirectory();
      assertThat(otherProcessLock(directory))
          .startsWith("BUSY");
      assertThat(bindOnce(port))
          .isEqualTo(ADDRESS_IN_USE);

      process.close();

      assertThat(bindOnce(port))
          .isZero();
      assertThat(directory)
          .doesNotExist();
    } finally {
      closeAndRemove(process, root);
    }
    List<Long> left = TestPortKeepers.leftSince(keepersBefore);
    for (long pid : left) {
      TestPortKeepers.endIfStillListed(pid);
    }
    assertThat(left)
        .isEmpty();
  }

  @Test
  void stopThatAlwaysFailsKeepsTheLaunchGuardAskingUntilTheReapConfirmsAndThenReportsTheStopAsaLine() throws Exception {
    final List<Long> keepersBefore = TestPortKeepers.listed();
    Path root = sessionRoot();
    SandboxedProcess launched = MacOsLaunchers.withPayloadEnds(lines::add, root, end -> new FailingStop(TestPayloadEnds.unconfirmedFor(end,
            1)), MacOsPortKeeper::onThisHost)
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", "exec /bin/sleep 60")
            .sandboxRoot(temporary)
            .workingDirectory(temporary.toFile())
            .controlPlaneHint(java.net.URI.create("http://127.0.0.1:" + freePort() + "/"))
            .timeouts(TIMEOUTS)
            .logFile(temporary.resolve("guard.log")
                .toFile())
            .build());
    OsSandboxedProcess process = (OsSandboxedProcess) launched;
    try {
      final Path directory = onlySession(root);
      final long keeper = TestPortKeepers.recordedIn(directory);
      final List<Long> listedWhileItLives = TestPortKeepers.listed();
      Optional<SandboxControlPlaneBindGuard> launchGuard = process.controlPlaneBindGuard();

      Throwable first = catchThrowable(process::close);
      SandboxControlPlaneBindGuard afterTheFirstClose = process.controlPlaneBindGuard()
          .orElseThrow();
      boolean askingAfterTheFirstClose = afterTheFirstClose.asking();

      assertThat(keeper)
          .isGreaterThan(1);
      assertThat(listedWhileItLives)
          .contains(keeper);
      assertThat(first)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(afterTheFirstClose)
          .isSameAs(launchGuard.orElseThrow());
      assertThat(askingAfterTheFirstClose)
          .isTrue();

      process.close();

      assertThat(process.controlPlaneBindGuard()
          .orElseThrow())
          .isSameAs(afterTheFirstClose);
      assertThat(afterTheFirstClose.asking())
          .isFalse();
      assertThat(lines)
          .filteredOn(line -> line.startsWith("the stop of macOS session"))
          .isNotEmpty();
      assertThat(endedAtTheFirstRead(process.pid()))
          .matches(ENDED);
      assertThat(directory)
          .doesNotExist();
    } finally {
      closeAndRemove(process, root);
    }
    assertThat(TestPortKeepers.leftSince(keepersBefore))
        .isEmpty();
  }

  @Test
  void throwAfterTheStartEndsThePayloadThroughTheReapAndDeletesTheDirectory() throws Exception {
    Path root = sessionRoot();
    Path pid = temporary.resolve("payload.pid");
    IllegalStateException failure = new IllegalStateException("thrown after host.start");
    MacOsProcessStarter throwing = (request, command, proxyUrl, directory, enroll) -> {
      OsSandboxedProcessLauncher.startProcess(request, command, proxyUrl, directory, enroll);
      awaitFile(pid);
      throw failure;
    };
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.throughServices(lines::add, throwing, new MacOsLaunchServices(
        SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(root),
        UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted));
    try {
      Throwable thrown = catchThrowable(() -> launcher.launch(request("echo $$ > payload.pid; exec /bin/sleep 60")));

      assertThat(thrown)
          .isSameAs(failure);
      long payload = Long.parseLong(Files.readString(pid)
          .strip());
      assertThat(endedAtTheFirstRead(payload))
          .matches(ENDED);
      assertThat(sessionsUnder(root))
          .isEmpty();
    } finally {
      removeSessionsUnder(root);
    }
  }

  @Test
  void startedLineConsumerFailureEndsThePayloadAndLeavesNoSessionAndNoKeeper() throws Exception {
    final List<Long> keepersBefore = TestPortKeepers.listed();
    Path root = sessionRoot();
    IllegalStateException failure = new IllegalStateException("diagnostics failed on the started line");
    AtomicLong keeperAtTheStartedLine = new AtomicLong(-1);
    List<Long> listedAtTheStartedLine = new CopyOnWriteArrayList<>();
    Consumer<String> failing = message -> {
      lines.add(message);
      if (message.startsWith(STARTED)) {
        keeperAtTheStartedLine.set(liveKeeperOf(root, listedAtTheStartedLine));
        throw failure;
      }
    };
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.withPayloadEnds(failing, root, UnaryOperator.identity(),
        MacOsPortKeeper::onThisHost);
    try {
      Throwable thrown = catchThrowable(() -> launcher.launch(request("exec /bin/sleep 60")));
      long payload = lines.stream()
          .filter(line -> line.startsWith(STARTED))
          .mapToLong(line -> Long.parseLong(line.substring(STARTED.length())))
          .findFirst()
          .orElse(0);

      assertThat(thrown)
          .isSameAs(failure);
      assertThat(keeperAtTheStartedLine.get())
          .isGreaterThan(1);
      assertThat(listedAtTheStartedLine)
          .contains(keeperAtTheStartedLine.get());
      assertThat(payload)
          .isGreaterThan(1);
      assertThat(endedAtTheFirstRead(payload))
          .matches(ENDED);
      assertThat(sessionsUnder(root))
          .isEmpty();
    } finally {
      removeSessionsUnder(root);
    }
    assertThat(TestPortKeepers.leftSince(keepersBefore))
        .isEmpty();
  }

  @Test
  void consumerFailureOnTheFirstDeliveryAfterTheKeeperSpawnStartsNoPayloadAndLeavesNoSessionAndNoKeeper() throws Exception {
    final List<Long> keepersBefore = TestPortKeepers.listed();
    Path root = sessionRoot();
    IllegalStateException failure = new IllegalStateException("diagnostics failed after the keeper spawn");
    AtomicBoolean spawned = new AtomicBoolean();
    List<String> refusedLine = new CopyOnWriteArrayList<>();
    Consumer<String> failing = message -> {
      lines.add(message);
      if (spawned.get() && refusedLine.isEmpty()) {
        refusedLine.add(message);
        throw failure;
      }
    };
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.throughServices(failing, OsSandboxedProcessLauncher::startProcess,
        new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open,
            Optional.of(root), UnaryOperator.identity())
            .afterPortKeeperSpawn(() -> spawned.set(true)));
    try {
      Throwable thrown = catchThrowable(() -> launcher.launch(request("exec /bin/sleep 60")));
      System.out.println("K22b refused at the line " + refusedLine + ", lines " + lines);

      assertThat(thrown)
          .isSameAs(failure);
      assertThat(lines)
          .noneMatch(line -> line.startsWith(STARTED));
      assertThat(sessionsUnder(root))
          .isEmpty();
    } finally {
      removeSessionsUnder(root);
    }
    assertThat(TestPortKeepers.leftSince(keepersBefore))
        .isEmpty();
  }

  @Test
  void secondLoaderSweepAnswersBusyOnTheFirstLoadersLiveRecordAndTheFlockStillRefusesAnotherProcess() throws Exception {
    final List<Long> keepersBefore = TestPortKeepers.listed();
    Path root = sessionRoot();
    SandboxedProcess process = MacOsLaunchers.withPayloadEnds(lines::add, root, UnaryOperator.identity(), MacOsPortKeeper::onThisHost)
        .launch(request("exec /bin/sleep 60"));
    try {
      Path directory = onlySession(root);
      final long keeper = TestPortKeepers.recordedIn(directory);
      final List<Long> listedWhileItLives = TestPortKeepers.listed();
      List<String> swept = new CopyOnWriteArrayList<>();
      try (URLClassLoader second = new URLClassLoader(classPath(), ClassLoader.getPlatformClassLoader())) {
        Class<?> loaded = second.loadClass(SecondLoaderSweepMain.class.getName());
        Method sweep = loaded.getDeclaredMethod("sweep", Path.class, Consumer.class);
        sweep.setAccessible(true);
        Consumer<String> collect = swept::add;
        sweep.invoke(null, root.resolve(LauncherSessionDirectory.NAME), collect);
        assertThat(loaded.getClassLoader())
            .isSameAs(second);
      }

      assertThat(directory.resolve(MacOsSessionMetadata.FILE_NAME))
          .exists();
      System.out.println("K23 second loader swept " + swept);
      assertThat(keeper)
          .isGreaterThan(1);
      assertThat(listedWhileItLives)
          .contains(keeper);
      assertThat(swept)
          .isEmpty();
      assertThat(otherProcessLock(directory))
          .startsWith("BUSY");
    } finally {
      closeAndRemove(process, root);
    }
    assertThat(TestPortKeepers.leftSince(keepersBefore))
        .isEmpty();
  }

  @Test
  void sameLoaderAcquireIsBusyForEveryOwnHolderState() throws Exception {
    Path root = sessionRoot();
    Path recoveredRoot = Files.createDirectory(temporary.toRealPath()
        .resolve("recovered"));
    ConfirmGate closing = new ConfirmGate();
    ConfirmGate recovering = new ConfirmGate();
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(LOOPBACK, List.of(), Optional.empty(), "holder states",
        NoOp::ignore, new SandboxSocketAddressResolver(), new Server());
    SessionOutbox outbox = SessionOutbox.handedOver(lines::add, TIMEOUTS);
    Map<String, List<String>> answers = new LinkedHashMap<>();
    List<Thread> started = new ArrayList<>();
    OsSandboxedProcess process = null;
    try {
      MacOsSessionTeardown teardown = TestSessions.prepared(stubbedAt(root, closing), ledger.reserve(1, 1, ProxyFixedShare.MAC_OS,
          0), outbox, TIMEOUTS);
      Path directory = teardown.directory();
      answers.put("launching", acquires(directory));
      process = TestSessions.openPrepared(teardown, new ForcedStubProcess(Optional.empty(), true), proxy, null, Optional.empty(),
          outbox, TIMEOUTS, TestHostTools.netstatQueries(TIMEOUTS));
      answers.put("open", acquires(directory));
      OsSandboxedProcess opened = process;
      List<String> firstClose = new CopyOnWriteArrayList<>();
      Thread closer = Thread.ofPlatform()
          .start(() -> {
            Throwable thrown = catchThrowable(opened::close);
            firstClose.add("first close " + (thrown == null ? "returned" : thrown.getClass()
                .getSimpleName()));
          });
      started.add(closer);
      closing.awaitHeld();
      answers.put("closing", acquires(directory));
      closing.letGo();
      closer.join(PROTOCOL_LIMIT.toMillis());
      List<String> unfinished = new ArrayList<>(firstClose);
      unfinished.addAll(acquires(directory));
      answers.put("unfinished", unfinished);
      process.close();
      answers.put("after the close's last step", List.of(recordState(directory)));

      Path abandoned = TestSessionRoots.newSession(recoveredRoot, new StubDirectoryAcl())
          .path();
      TestSessions.abandoned(abandoned, TIMEOUTS, Optional.empty(), false);
      MacOsLaunchServices recoveredServices = stubbedAt(recoveredRoot, recovering);
      Thread sweeper = Thread.ofPlatform()
          .start(() -> TestSweeps.sweep(abandoned.getParent(), recoveredServices, TIMEOUTS, lines::add));
      started.add(sweeper);
      recovering.awaitHeld();
      answers.put("a recovered run", acquires(abandoned));
      recovering.letGo();
      sweeper.join(PROTOCOL_LIMIT.toMillis());
      answers.put("after GaveUp", List.of(recordState(abandoned), "this loader " + TestLeases.answer(abandoned)));
    } finally {
      closing.letGo();
      recovering.letGo();
      for (Thread thread : started) {
        thread.join(PROTOCOL_LIMIT.toMillis());
      }
      if (process != null) {
        catchThrowable(process::close);
      }
      proxy.close();
      removeSessionsUnder(root);
      removeSessionsUnder(recoveredRoot);
    }
    System.out.println("P1 " + answers);

    List<String> busy = List.of("this loader BUSY", "child JVM BUSY");
    assertThat(answers)
        .containsExactly(Map.entry("launching", busy), Map.entry("open", busy), Map.entry("closing", busy),
            Map.entry("unfinished", List.of("first close SandboxEndUnconfirmedException", "this loader BUSY", "child JVM BUSY")),
            Map.entry("after the close's last step", List.of("record gone")), Map.entry("a recovered run", busy),
            Map.entry("after GaveUp", List.of("record kept", "this loader ACQUIRED")));
  }

  @Test
  void secondLoaderAndChildJvmSweepsAtEachCreateStepSeeNothingDeleteNothingAndFindThePublishedRecordBusy() throws Exception {
    Path root = sessionRoot();
    Path directory = TestSessionRoots.newSession(root, new MacOsDirectoryAcl())
        .path();
    CreateStepGate gate = new CreateStepGate();
    CompletableFuture<MacOsSessionOwner> created = new CompletableFuture<>();
    Map<String, List<String>> observed = new LinkedHashMap<>();
    Thread creator = Thread.ofPlatform()
        .start(() -> {
          try {
            created.complete(TestOwners.create(directory, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, TIMEOUTS,
                lines::add, gate::hold));
          } catch (RuntimeException | Error failure) {
            created.completeExceptionally(failure);
          }
        });
    try (URLClassLoader second = new URLClassLoader(classPath(), ClassLoader.getPlatformClassLoader())) {
      Method sweep = second.loadClass(SecondLoaderSweepMain.class.getName())
          .getDeclaredMethod("sweep", Path.class, Consumer.class);
      sweep.setAccessible(true);
      for (MacOsSessionCreateStep step : MacOsSessionCreateStep.values()) {
        if (created.isDone()) {
          observed.put(step.name(), List.of("the create had ended"));
          break;
        }
        observed.put(step.name(), gate.reached(step) ? sweptAt(directory, step == MacOsSessionCreateStep.RENAMED
            ? MacOsSessionMetadata.FILE_NAME : MacOsSessionMetadata.STAGED_FILE_NAME, sweep) : List.of("not reached"));
        gate.release(step);
      }
      MacOsSessionOwner owner = created.get(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
      try {
        observed.put("after the rename", sweptAt(directory, MacOsSessionMetadata.FILE_NAME, sweep));
      } finally {
        TestSessions.release(owner);
      }
    } finally {
      gate.releaseAll();
      creator.join(PROTOCOL_LIMIT.toMillis());
      removeSessionsUnder(root);
      System.out.println("K24 " + observed + ", creator alive " + creator.isAlive());
    }

    assertThat(creator.isAlive())
        .isFalse();

    String staged = MacOsSessionMetadata.STAGED_FILE_NAME;
    String refused = "[" + SecondLoaderSweepMain.REFUSED + "Another launch held the macOS session root lock " + directory.getParent()
        .resolve(MacOsSessionRootLock.FILE_NAME) + " for the whole PT1S this launch may wait for it, so warden refuses this launch]";
    String unseen = "lockless []";
    String busy = "lockless [" + directory.getFileName() + " BUSY 35]";
    List<String> unlocked = List.of("second loader " + refused, "child JVM " + refused, "entries kept", "names [m-control, " + staged
        + "]", "markers 0", staged + " other process GOT", unseen);
    List<String> locked = List.of("second loader " + refused, "child JVM " + refused, "entries kept", "names [m-control, " + staged
        + "]", "markers 0", staged + " other process BUSY 35", unseen);
    List<String> marked = List.of("second loader " + refused, "child JVM " + refused, "entries kept", "names [m-control, " + staged
        + "]", "markers 64", staged + " other process BUSY 35", unseen);
    List<String> renamed = List.of("second loader " + refused, "child JVM " + refused, "entries kept", "names [m-control, "
        + MacOsSessionMetadata.FILE_NAME + "]", "markers 64", MacOsSessionMetadata.FILE_NAME + " other process BUSY 35", busy);
    List<String> published = List.of("second loader []", "child JVM []", "entries kept", "names [m-control, "
        + MacOsSessionMetadata.FILE_NAME + "]", "markers 64", MacOsSessionMetadata.FILE_NAME + " other process BUSY 35", busy);
    assertThat(observed)
        .containsExactly(Map.entry("STAGED", unlocked), Map.entry("LOCKED", locked), Map.entry("MARKED", marked),
            Map.entry("VERIFIED", marked), Map.entry("WRITTEN", marked), Map.entry("RENAMING", marked),
            Map.entry("RENAMED", renamed), Map.entry("after the rename", published));
  }

  @Test
  void createWithTheRealAclPublishesTheRecordAndanAclEntryOnTheStagedFileRefuses() throws Exception {
    Path root = sessionRoot();
    Map<String, List<String>> observed = new LinkedHashMap<>();
    try {
      for (String entry : List.of("none", "on the staged file")) {
        observed.put(entry, createdWithTheRealAcl(root, entry));
      }
    } finally {
      removeSessionsUnder(root);
    }
    System.out.println("REAL ACL " + observed);

    assertThat(observed)
        .containsExactly(Map.entry("none", List.of("created", "names [m-control, " + MacOsSessionMetadata.FILE_NAME + "]",
            "markers 64")), Map.entry("on the staged file", List.of("chmod +a 0", "refused"
            + " dev.marcinromanowski.warden.api.SandboxEstablishmentException: macOS session ownership files must have no ACL"
            + " entries", "directory deleted")));
  }

  @Test
  void recoveredSweepAfterItsJvmIsKilledReleasesTheKeeperByNonceFreesThePortAndDeletesTheDirectory() throws Exception {
    final List<Long> keepersBefore = TestPortKeepers.listed();
    Path parent = temporary.toRealPath();
    Path protocol = parent.resolve("protocol");
    Process holder = holder(parent, protocol);
    long keeper = -1;
    try {
      List<String> ready = protocolLine(holder, protocol);
      keeper = ready.size() > 3 && ready.get(3)
          .matches("[1-9][0-9]*") ? Long.parseLong(ready.get(3)) : -1;
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      final Path directory = Path.of(ready.get(1));
      int port = Integer.parseInt(ready.get(2));
      holder.destroyForcibly();
      assertThat(holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();

      assertThat(bindOnce(port))
          .isEqualTo(ADDRESS_IN_USE);

      TestSweeps.sweep(parent.resolve(LauncherSessionDirectory.NAME), new MacOsLaunchServices(
          SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(parent),
          UnaryOperator.identity()), SandboxTimeouts.defaults(), lines::add);

      final boolean keeperGone = TestPortKeepers.gone(keeper);

      assertThat(keeper)
          .isGreaterThan(1);
      assertThat(keeperGone)
          .isTrue();
      assertThat(bindOnce(port))
          .isZero();
      assertThat(directory)
          .doesNotExist();
      assertThat(lines)
          .contains("Reclaimed abandoned macOS session " + directory.getFileName());
    } finally {
      TestProcesses.killProcessGroup(holder);
      TestPortKeepers.endIfStillListed(keeper);
      removeSessionsUnder(parent);
    }
    assertThat(TestPortKeepers.leftSince(keepersBefore))
        .isEmpty();
  }

  @Test
  void g1ReturningCloseWithTheEndUnconfirmedLeavesaGuardThatEndsaSetsidChildListeningOnTheWildcardOfTheControlPlanePort()
      throws Exception {
    GuardWindow window = afterAnUnconfirmedClose("0.0.0.0");

    assertThat(window.listening())
        .startsWith("listening ");
    assertThat(window.goneWithinTheGuardsLimit())
        .isTrue();
    assertThat(window.peerAfterTheLimit())
        .startsWith("refused");
    assertThat(window.lines())
        .anyMatch(line -> line.contains(NON_LOOPBACK));
    assertThat(window.leftAfterTheConfirmingClose())
        .isEmpty();
  }

  @Test
  void g1LoopbackControlChildListeningOnLoopbackAfterTheUnconfirmedCloseRunsOnUntilTheConfirmingClose() throws Exception {
    GuardWindow window = afterAnUnconfirmedClose("127.0.0.1");

    assertThat(window.listening())
        .startsWith("listening ");
    assertThat(window.goneWithinTheGuardsLimit())
        .isFalse();
    assertThat(window.peerAfterTheLimit())
        .startsWith("refused");
    assertThat(window.lines())
        .noneMatch(line -> line.contains(NON_LOOPBACK));
    assertThat(window.leftAfterTheConfirmingClose())
        .isEmpty();
  }

  @Test
  void g2PayloadThatIgnoresTermAndListensOnTheWildcardDuringTheGracefulWaitIsEndedByaGuardBeforeTheWaitEnds() throws Exception {
    Path root = sessionRoot();
    Path workspace = temporary.toRealPath();
    int port = freePort();
    InetAddress peer = nonLoopbackAddress();
    SandboxedProcess process = guardRowsLauncher(root, UnaryOperator.identity())
        .launch(hintedRequest("exec /usr/bin/perl -MIO::Socket::INET -e '" + LISTEN_AT_THE_TERM + "' " + port + " 0.0.0.0", port,
            LONG_GRACE));
    long payload = -1;
    long keeper = -1;
    String listening = "none";
    String peerAtTheListen = "not tried";
    String peerAfterTheLimit = "not tried";
    List<String> netstat = List.of();
    boolean goneBeforeTheGraceEnded = false;
    Duration closeTook = null;
    Throwable closed = null;
    try {
      payload = Long.parseLong(awaitLine(workspace.resolve("child.pid")));
      keeper = TestPortKeepers.recordedIn(onlySession(root));
      final long closing = System.nanoTime();
      AtomicLong closeEnded = new AtomicLong();
      final CompletableFuture<Throwable> close = CompletableFuture.supplyAsync(() -> {
        Throwable thrown = catchThrowable(process::close);
        closeEnded.set(System.nanoTime());
        return thrown;
      });
      listening = awaitLine(workspace.resolve("child.out"));
      peerAtTheListen = peerConnect(peer, port);
      goneBeforeTheGraceEnded = goneWithin(payload, GUARD_LIMIT);
      netstat = listeners(port);
      peerAfterTheLimit = peerConnect(peer, port);
      closed = close.get(LONG_GRACE.gracefulShutdown()
          .plus(PROTOCOL_LIMIT)
          .toSeconds(), TimeUnit.SECONDS);
      closeTook = Duration.ofNanos(closeEnded.get() - closing);
    } finally {
      closeAndRemove(process, root);
    }
    List<String> left = leftOf(payload, keeper);
    endWhatIsLeft(payload, keeper);
    System.out.println("G-2 payload " + payload + " " + listening + ", peer at the listen " + peerAtTheListen
        + ", gone within the guard's limit while the close waits " + goneBeforeTheGraceEnded + ", netstat " + netstat
        + ", peer after the limit " + peerAfterTheLimit + ", close took " + closeTook + " threw " + closed + ", guard lines "
        + guardLines() + ", left " + left);

    assertThat(listening)
        .startsWith("listening ");
    assertThat(goneBeforeTheGraceEnded)
        .isTrue();
    assertThat(peerAfterTheLimit)
        .startsWith("refused");
    assertThat(lines)
        .anyMatch(line -> line.contains(NON_LOOPBACK));
    assertThat(closed)
        .isNull();
    assertThat(closeTook)
        .isLessThan(LONG_GRACE.gracefulShutdown());
    assertThat(left)
        .isEmpty();
  }

  @Test
  void g3RunningGuardEndsaSetsidChildListeningOnTheWildcardOfTheControlPlanePortWhileTheSessionIsOpen() throws Exception {
    Path root = sessionRoot();
    Path workspace = temporary.toRealPath();
    int port = freePort();
    InetAddress peer = nonLoopbackAddress();
    SandboxedProcess process = guardRowsLauncher(root, UnaryOperator.identity())
        .launch(hintedRequest(listenAtTheTrigger(port, "0.0.0.0"), port, TIMEOUTS));
    long child = -1;
    long keeper = -1;
    String atTheTrigger = "not reached";
    String listening = "none";
    String peerAtTheListen = "not tried";
    String peerAfterTheLimit = "not tried";
    boolean gone = false;
    List<String> netstat = List.of();
    try {
      child = Long.parseLong(awaitLine(workspace.resolve("child.pid")));
      keeper = TestPortKeepers.recordedIn(onlySession(root));
      atTheTrigger = ended(child) ? ENDED_BEFORE_THE_TRIGGER : ALIVE_AT_THE_TRIGGER;
      Files.writeString(workspace.resolve("listen.now"), "now");
      listening = awaitLine(workspace.resolve("child.out"));
      peerAtTheListen = peerConnect(peer, port);
      gone = goneWithin(child, GUARD_LIMIT);
      netstat = listeners(port);
      peerAfterTheLimit = peerConnect(peer, port);
    } finally {
      closeAndRemove(process, root);
    }
    List<String> left = leftOf(child, keeper);
    endWhatIsLeft(child, keeper);
    System.out.println("G-3 child " + child + " " + atTheTrigger + ", " + listening + ", peer at the listen " + peerAtTheListen
        + ", gone within the guard's limit " + gone + ", netstat " + netstat + ", peer after the limit " + peerAfterTheLimit
        + ", guard lines " + guardLines() + ", left " + left);

    assertThat(atTheTrigger)
        .isEqualTo(ALIVE_AT_THE_TRIGGER);
    assertThat(listening)
        .startsWith("listening ");
    assertThat(gone)
        .isTrue();
    assertThat(peerAfterTheLimit)
        .startsWith("refused");
    assertThat(lines)
        .anyMatch(line -> line.contains(NON_LOOPBACK));
    assertThat(left)
        .isEmpty();
  }

  private GuardWindow afterAnUnconfirmedClose(String address) throws Exception {
    Path root = sessionRoot();
    Path workspace = temporary.toRealPath();
    int port = freePort();
    InetAddress peer = nonLoopbackAddress();
    SandboxedProcess process = guardRowsLauncher(root, end -> new FailingStop(TestPayloadEnds.unconfirmedFor(end, 1)))
        .launch(hintedRequest(listenAtTheTrigger(port, address), port, TIMEOUTS));
    long child = -1;
    long keeper = -1;
    Throwable first = null;
    String atTheTrigger = "not reached";
    String listening = "none";
    String peerAtTheListen = "not tried";
    String peerAfterTheLimit = "not tried";
    boolean gone = false;
    List<String> netstat = List.of();
    try {
      child = Long.parseLong(awaitLine(workspace.resolve("child.pid")));
      keeper = TestPortKeepers.recordedIn(onlySession(root));
      first = catchThrowable(process::close);
      atTheTrigger = ended(child) ? ENDED_BEFORE_THE_TRIGGER : ALIVE_AT_THE_TRIGGER;
      Files.writeString(workspace.resolve("listen.now"), "now");
      listening = awaitLine(workspace.resolve("child.out"));
      peerAtTheListen = peerConnect(peer, port);
      gone = goneWithin(child, GUARD_LIMIT);
      netstat = listeners(port);
      peerAfterTheLimit = peerConnect(peer, port);
    } finally {
      closeAndRemove(process, root);
    }
    List<String> left = leftOf(child, keeper);
    endWhatIsLeft(child, keeper);
    System.out.println("G-1 " + address + " child " + child + ", first close " + first + ", " + atTheTrigger + ", " + listening
        + ", peer " + peer + " at the listen " + peerAtTheListen + ", gone within the guard's limit " + gone + ", netstat " + netstat
        + ", peer after the limit " + peerAfterTheLimit + ", guard lines " + guardLines() + ", left " + left);
    assertThat(first)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(atTheTrigger)
        .isEqualTo(ALIVE_AT_THE_TRIGGER);
    return new GuardWindow(listening, gone, peerAfterTheLimit, List.copyOf(lines), left);
  }

  private OsSandboxedProcessLauncher guardRowsLauncher(Path root, UnaryOperator<MacOsPayloadEnd> payloadEnds) {
    return MacOsLaunchers.throughServices(lines::add, OsSandboxedProcessLauncher::startProcess, new MacOsLaunchServices(
        SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(root),
        UnaryOperator.identity())
        .payloadEnds(payloadEnds));
  }

  private SandboxLaunchRequest hintedRequest(String script, int port, SandboxTimeouts timeouts) throws IOException {
    Path workspace = temporary.toRealPath();
    return SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "guard rows", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE))
        .controlPlaneHint(java.net.URI.create("http://127.0.0.1:" + port + "/"))
        .timeouts(timeouts)
        .logFile(workspace.resolve("guard.log")
            .toFile())
        .build();
  }

  private static String listenAtTheTrigger(int port, String address) {
    return "/usr/bin/perl -MIO::Socket::INET -MPOSIX -e '" + LISTEN_AT_THE_TRIGGER + "' " + port + " " + address
        + "; exec /bin/sleep 60";
  }

  private List<String> guardLines() {
    return lines.stream()
        .filter(line -> line.startsWith("control-plane bind guard") || line.contains(NON_LOOPBACK))
        .map(line -> line.length() > 200 ? line.substring(0, 200) : line)
        .toList();
  }

  private static String awaitLine(Path file) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (!Files.exists(file) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
    return Files.exists(file) ? Files.readString(file)
        .strip() : "no " + file.getFileName();
  }

  private static boolean goneWithin(long pid, Duration limit) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(limit);
    while (!ended(pid)) {
      if (!deadline.ahead()) {
        return false;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return true;
  }

  private static boolean ended(long pid) throws IOException {
    String state = processState(pid);
    return state.matches(ENDED);
  }

  private static boolean awaitEndedMatches(long pid) throws IOException {
    String state = awaitEnded(pid);
    return state.matches(ENDED);
  }

  private static void endWhatIsLeft(long member, long keeper) throws IOException {
    if (member > 1 && TestProcesses.run(List.of("/bin/ps", "-ww", "-o", "args=", "-p", Long.toString(member)))
        .output()
        .contains("child.pid.partial")) {
      ProcessHandle.of(member)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
    TestPortKeepers.endIfStillListed(keeper);
  }

  private static List<String> leftOf(long member, long keeper) throws IOException {
    List<String> left = new ArrayList<>();
    for (long pid : new long[] {member, keeper}) {
      if (pid > 1 && !awaitEndedMatches(pid)) {
        left.add(pid + " " + processState(pid));
      }
    }
    if (keeper <= 1) {
      left.add("no port keeper pid in the record");
    }
    return left;
  }

  private static InetAddress nonLoopbackAddress() throws IOException {
    return java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())
        .stream()
        .filter(face -> {
          try {
            return face.isUp() && !face.isLoopback();
          } catch (java.net.SocketException unreadable) {
            return false;
          }
        })
        .flatMap(face -> java.util.Collections.list(face.getInetAddresses())
            .stream())
        .filter(address -> address instanceof java.net.Inet4Address && !address.isLinkLocalAddress())
        .findFirst()
        .orElseThrow(() -> new IOException("this host has no non-loopback IPv4 address to connect from"));
  }

  private static String peerConnect(InetAddress peer, int port) {
    try (java.net.Socket socket = new java.net.Socket()) {
      socket.connect(new java.net.InetSocketAddress(peer, port), 1000);
      socket.setSoTimeout(1000);
      java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.InputStreamReader(socket.getInputStream(),
          java.nio.charset.StandardCharsets.US_ASCII));
      String read = reader.readLine();
      return "connected, read " + read;
    } catch (IOException refused) {
      return "refused " + refused;
    }
  }

  private static List<String> listeners(int port) throws IOException {
    return TestProcesses.run(List.of("/usr/sbin/netstat", "-an", "-p", "tcp"))
        .output()
        .lines()
        .filter(line -> line.contains("LISTEN") && Arrays.stream(line.trim()
                .split("\\s+"))
            .anyMatch(column -> column.endsWith("." + port)))
        .map(String::trim)
        .toList();
  }

  private Path sessionRoot() throws IOException {
    return Files.createDirectory(temporary.toRealPath()
        .resolve("sessions"));
  }

  private SandboxLaunchRequest request(String script) throws IOException {
    Path workspace = temporary.toRealPath();
    return SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "teardown rows", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE))
        .timeouts(TIMEOUTS)
        .logFile(workspace.resolve("teardown.log")
            .toFile())
        .build();
  }

  private static Path onlySession(Path root) throws IOException {
    List<Path> sessions = sessionsUnder(root);
    assertThat(sessions)
        .hasSize(1);
    return sessions.getFirst();
  }

  private static List<Path> sessionsUnder(Path root) throws IOException {
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    if (!Files.isDirectory(parent)) {
      return List.of();
    }
    try (Stream<Path> entries = Files.list(parent)) {
      return entries.filter(Files::isDirectory)
          .toList();
    }
  }

  private int proxyPort() {
    return lines.stream()
        .filter(line -> line.startsWith("proxy started port="))
        .map(line -> Integer.parseInt(line.substring("proxy started port=".length())
            .split(" ")[0]))
        .findFirst()
        .orElseThrow();
  }

  private int freePort() {
    int descriptor = binding.open(false);
    try {
      assertThat(binding.bindAddress(descriptor, LOOPBACK, 0))
          .isZero();
      return binding.socketOf(ProcessHandle.current()
          .pid(), descriptor)
          .facts()
          .orElseThrow()
          .localPort();
    } finally {
      binding.close(descriptor);
    }
  }

  private int bindOnce(int port) {
    int descriptor = binding.open(false);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      return binding.bindAddress(descriptor, LOOPBACK, port);
    } finally {
      binding.close(descriptor);
    }
  }

  private static MacOsLaunchServices stubbedAt(Path root, ConfirmGate gate) {
    return new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), StubMacOsLaunchAccess::new, Optional.of(root),
        UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted)
        .registry(new MacOsSessionRegistry(new ShutdownHooks(_ -> {}, _ -> {})))
        .payloadEnds(gate::holding);
  }

  private List<String> acquires(Path directory) throws IOException {
    return List.of("this loader " + TestLeases.answer(directory), "child JVM " + childJvmAcquire(directory));
  }

  private String childJvmAcquire(Path directory) throws IOException {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        RecordAcquireMain.class.getName(), directory.toString());
    Process child = TestProcesses.start(command, temporary, Map.of());
    if (child.pid() <= 1) {
      throw new IllegalStateException("the acquiring JVM started with pid " + child.pid());
    }
    SandboxExecResult run = TestProcesses.completed(child, PROTOCOL_LIMIT, command);
    List<String> printed = run.output()
        .strip()
        .lines()
        .toList();
    return run.exitCode() == 0 && !printed.isEmpty() ? printed.getLast() : "exit " + run.exitCode() + ", printed " + run.output();
  }

  private static List<String> createdWithTheRealAcl(Path root, String entry) throws IOException {
    Path directory = TestSessionRoots.newSession(root, new MacOsDirectoryAcl())
        .path();
    List<String> observed = new ArrayList<>();
    Throwable refused = catchThrowable(() -> {
      MacOsSessionOwner owner = TestOwners.create(directory, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open,
          TIMEOUTS, _ -> {}, reached -> {
            if (reached == MacOsSessionCreateStep.LOCKED && entry.equals("on the staged file")) {
              observed.add("chmod +a " + aclEntryOn(directory.resolve(MacOsSessionMetadata.STAGED_FILE_NAME)));
            }
          });
      try {
        observed.add("created");
        List<String> names = namesIn(directory);
        observed.add("names " + names.stream()
            .filter(name -> !name.matches(MARKER))
            .toList());
        observed.add("markers " + names.stream()
            .filter(name -> name.matches(MARKER))
            .count());
      } finally {
        TestSessions.release(owner);
      }
    });
    if (refused != null) {
      observed.add("refused " + TestSessions.causeChain(refused));
      TestSessions.failedLaunch(directory, refused);
      observed.add(Files.exists(directory) ? "directory kept" : "directory deleted");
    }
    return observed;
  }

  private static int aclEntryOn(Path file) {
    try {
      return TestProcesses.run(List.of("/bin/chmod", "+a", "everyone deny read", file.toString()))
          .exitCode();
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private List<String> sweptAt(Path directory, String name, Method sweep) throws ReflectiveOperationException, IOException {
    List<String> before = namesIn(directory);
    List<String> secondLoader = new CopyOnWriteArrayList<>();
    Consumer<String> collect = secondLoader::add;
    sweep.invoke(null, directory.getParent(), collect);
    List<String> childJvm = childJvmSweep(directory.getParent());
    List<String> after = namesIn(directory);
    return List.of("second loader " + secondLoader, "child JVM " + childJvm, after.equals(before) ? "entries kept"
        : "entries " + before + " became " + after, "names " + after.stream()
        .filter(entry -> !entry.matches(MARKER))
        .toList(), "markers " + after.stream()
        .filter(entry -> entry.matches(MARKER))
        .count(), name + " other process " + otherProcessLock(directory, name), "lockless " + TestSweeps.lockless(
        directory.getParent(), MacOsSessionTeardownEnforcementTest::otherProcessLockOrFailure));
  }

  private static String otherProcessLockOrFailure(Path directory) {
    try {
      return otherProcessLock(directory);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private List<String> childJvmSweep(Path parent) throws IOException {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        RecordSweepMain.class.getName(), parent.toString());
    Process child = TestProcesses.start(command, temporary, Map.of());
    if (child.pid() <= 1) {
      throw new IllegalStateException("the sweeping JVM started with pid " + child.pid());
    }
    SandboxExecResult run = TestProcesses.completed(child, PROTOCOL_LIMIT, command);
    List<String> printed = run.output()
        .strip()
        .lines()
        .toList();
    if (run.exitCode() != 0 || printed.isEmpty() || !printed.getLast()
        .equals("SWEEP DONE")) {
      return List.of("exit " + run.exitCode() + ", printed " + run.output());
    }
    return printed.stream()
        .filter(line -> line.startsWith("SWEPT "))
        .map(line -> line.substring("SWEPT ".length()))
        .toList();
  }

  private static List<String> namesIn(Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }

  private static String recordState(Path directory) {
    return Files.exists(directory.resolve(MacOsSessionMetadata.FILE_NAME)) ? "record kept" : "record gone";
  }

  private static String otherProcessLock(Path directory) throws IOException {
    return otherProcessLock(directory, MacOsSessionMetadata.FILE_NAME);
  }

  private static String otherProcessLock(Path directory, String name) throws IOException {
    SandboxExecResult run = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e", OTHER_PROCESS_LOCK,
        directory.resolve(name)
            .toString()));
    return run.exitCode() == 0 ? run.output()
        .strip() : "exit " + run.exitCode() + ", printed " + run.output();
  }

  private static URL[] classPath() {
    return Arrays.stream(System.getProperty("java.class.path")
            .split(java.io.File.pathSeparator))
        .map(entry -> {
          try {
            return Path.of(entry)
                .toUri()
                .toURL();
          } catch (java.net.MalformedURLException malformed) {
            throw new IllegalStateException(malformed);
          }
        })
        .toArray(URL[]::new);
  }

  private Process holder(Path parent, Path protocol) throws IOException {
    List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        RecoveredSweepHolderMain.class.getName(), parent.toString(), protocol.toString()));
    Process holder = TestProcesses.start(command, parent, Map.of());
    if (holder.pid() <= 1) {
      throw new IllegalStateException("the holder JVM started with pid " + holder.pid());
    }
    return holder;
  }

  private static List<String> protocolLine(Process holder, Path protocol) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (holder.isAlive() && deadline.ahead()) {
      if (Files.exists(protocol)) {
        String written = Files.readString(protocol);
        if (written.endsWith("\n")) {
          return List.of(written.strip()
              .split(" "));
        }
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return List.of("no protocol line, holder alive " + holder.isAlive());
  }

  private static String endedAtTheFirstRead(long pid) throws IOException {
    String first = processState(pid);
    String last = awaitEnded(pid);
    System.out.println("PAYLOAD pid " + pid + " first read " + first + ", last read " + last);
    return first;
  }

  private static long liveKeeperOf(Path root, List<Long> listed) {
    try {
      long keeper = TestPortKeepers.recordedIn(onlySession(root));
      listed.addAll(TestPortKeepers.listed());
      return keeper;
    } catch (IOException unread) {
      throw new UncheckedIOException(unread);
    }
  }

  private static String awaitEnded(long pid) throws IOException {
    long begun = System.nanoTime();
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    String state = processState(pid);
    while (!state.matches(ENDED) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      state = processState(pid);
    }
    System.out.println("PAYLOAD pid " + pid + " state " + state + " after " + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begun)
        + " ms");
    return state;
  }

  private static String processState(long pid) throws IOException {
    SandboxExecResult read = TestProcesses.run(List.of("/bin/ps", "-o", "stat=", "-p", Long.toString(pid)));
    String state = read.output()
        .strip();
    return read.exitCode() != 0 && state.isEmpty() ? "gone" : state;
  }

  private static void closeAndRemove(SandboxedProcess process, Path root) throws IOException {
    try {
      catchThrowable(process::close);
    } finally {
      removeSessionsUnder(root);
    }
  }

  private static void removeSessionsUnder(Path root) throws IOException {
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    if (!Files.isDirectory(parent)) {
      return;
    }
    try (Stream<Path> entries = Files.walk(parent)) {
      for (Path entry : entries.sorted(Comparator.reverseOrder())
          .filter(path -> !path.equals(parent))
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  private static void awaitFile(Path file) {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (!Files.exists(file) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
  }

  private static final class CreateStepGate {

    private final Map<MacOsSessionCreateStep, CountDownLatch> reached = new EnumMap<>(MacOsSessionCreateStep.class);
    private final Map<MacOsSessionCreateStep, CountDownLatch> released = new EnumMap<>(MacOsSessionCreateStep.class);

    private CreateStepGate() {
      for (MacOsSessionCreateStep step : MacOsSessionCreateStep.values()) {
        reached.put(step, new CountDownLatch(1));
        released.put(step, new CountDownLatch(1));
      }
    }

    void hold(MacOsSessionCreateStep step) {
      reached.get(step)
          .countDown();
      try {
        if (!released.get(step)
            .await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS)) {
          throw new IllegalStateException("the creator was not released at " + step + " within " + PROTOCOL_LIMIT);
        }
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
    }

    boolean reached(MacOsSessionCreateStep step) throws InterruptedException {
      return reached.get(step)
          .await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    }

    void release(MacOsSessionCreateStep step) {
      released.get(step)
          .countDown();
    }

    void releaseAll() {
      released.values()
          .forEach(CountDownLatch::countDown);
    }
  }

  private static final class ConfirmGate {

    private final CountDownLatch held = new CountDownLatch(1);
    private final CountDownLatch released = new CountDownLatch(1);
    private final AtomicBoolean first = new AtomicBoolean(true);

    private ConfirmGate() {
    }

    MacOsPayloadEnd holding(MacOsPayloadEnd delegate) {
      return new MacOsPayloadEnd() {
        @Override
        public void stop(StopMode mode, long deadlineNanos) {
          delegate.stop(mode, deadlineNanos);
        }

        @Override
        public EndProof forceEnd(long deadlineNanos) {
          return delegate.forceEnd(deadlineNanos);
        }

        @Override
        public EndProof confirm(long deadlineNanos) {
          if (!first.compareAndSet(true, false)) {
            return delegate.confirm(deadlineNanos);
          }
          held.countDown();
          awaitTheRelease();
          return new EndUnconfirmed(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, SandboxEndScanOutcome.notRun(), List.of(),
              Optional.empty());
        }

        @Override
        public boolean ended() {
          return delegate.ended();
        }
      };
    }

    void awaitHeld() throws InterruptedException {
      assertThat(held.await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS))
          .isTrue();
    }

    void letGo() {
      released.countDown();
    }

    private void awaitTheRelease() {
      try {
        released.await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }
}
