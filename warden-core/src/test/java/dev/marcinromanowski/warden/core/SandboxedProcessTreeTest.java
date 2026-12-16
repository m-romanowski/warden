package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxedProcessTreeTest {

  private static final ProcessView NO_START_TIMES = new ProcessView() {
    @Override
    public long now() {
      return 0;
    }

    @Override
    public OptionalLong startOf(ProcessHandle handle) {
      return OptionalLong.empty();
    }

    @Override
    public OptionalLong lastPid() {
      return OptionalLong.empty();
    }

    @Override
    public Optional<List<Long>> childrenOf(ProcessHandle handle) {
      return Optional.empty();
    }
  };

  private static final ProcessView STARTED_BEFORE_THE_TERM = new ProcessView() {
    @Override
    public long now() {
      return 100;
    }

    @Override
    public OptionalLong startOf(ProcessHandle handle) {
      return OptionalLong.of(50);
    }

    @Override
    public OptionalLong lastPid() {
      return OptionalLong.empty();
    }

    @Override
    public Optional<List<Long>> childrenOf(ProcessHandle handle) {
      return Optional.empty();
    }
  };

  private static final String CHILD_IGNORING_TERM =
      "trap '' TERM; /bin/sleep 120 & echo $!; trap - TERM; wait";
  private static final String CHILD_OBEYING_TERM = "/bin/sleep 120 & echo $!; wait";
  private static final IllegalStateException WALK_FAILURE = new IllegalStateException("the walk failed");
  private static final Duration HOLDS_SEVERAL_LATE_POLLS = Duration.ofSeconds(2);

  private Path sessions;
  @TempDir
  Path scratch;
  private final List<Runnable> afterTheRow = new ArrayList<>();
  private final List<String> delivered = new CopyOnWriteArrayList<>();

  @BeforeEach
  void openTheStubSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-tree-");
  }

  @AfterEach
  void removeWhatTheRowLeft() throws IOException {
    afterTheRow.forEach(Runnable::run);
    List<Path> tree;
    try (Stream<Path> walked = Files.walk(sessions)) {
      tree = walked.sorted(Comparator.reverseOrder())
          .toList();
    }
    for (Path entry : tree) {
      Files.deleteIfExists(entry);
    }
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void childIgnoringTermDoesNotOutliveCloseAndTheForceWaitsOnlyTheGracefulTime(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    Duration graceful = Duration.ofSeconds(1);
    Process direct = TestProcesses.start(List.of("/bin/sh", "-c", CHILD_IGNORING_TERM));
    long child = firstLinePid(direct);
    SandboxedProcess launched = launched(launcher, direct, graceful);

    long started = System.nanoTime();
    launched.close();

    assertThat(goneWithin(child, Duration.ofSeconds(5)))
        .isTrue();
    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isLessThan(graceful.plusSeconds(8));
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void treeThatObeysTermEndsTheCloseWithoutSpendingTheGracefulTime(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    Duration graceful = Duration.ofSeconds(60);
    Process direct = TestProcesses.start(List.of("/bin/sh", "-c", CHILD_OBEYING_TERM));
    long child = firstLinePid(direct);
    SandboxedProcess launched = launched(launcher, direct, graceful);

    long started = System.nanoTime();
    launched.close();

    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isLessThan(Duration.ofSeconds(30));
    assertThat(goneWithin(child, Duration.ofSeconds(5)))
        .isTrue();
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void treeGivenItsGracefulTimeFinishesWhatItDoesOnTheRequest(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    Path finished = scratch.toRealPath()
        .resolve("finished");
    Process direct = TestProcesses.start(List.of("/bin/sh", "-c",
        "/bin/sleep 120 & trap : TERM; echo $!; wait; /bin/sleep 0.3; echo done > " + finished));
    firstLinePid(direct);
    SandboxedProcess launched = launched(launcher, direct, Duration.ofSeconds(30));

    launched.close();

    assertThat(finished)
        .exists();
  }

  @Test
  void gracefulRequestOnLinuxLeavesTheDirectProcessOutWhenTheWalkWorks() throws Exception {
    ScriptedProcess direct = new ScriptedProcess(true, Stream::empty);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofMillis(100));

    launched.destroy();

    assertThat(direct.terminated)
        .hasValue(0);
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void forcedDestroyEndsTheChildrenAsWellAsTheDirectProcess(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    Process direct = TestProcesses.start(List.of("/bin/sh", "-c", CHILD_IGNORING_TERM));
    long child = firstLinePid(direct);
    SandboxedProcess launched = launched(launcher, direct, Duration.ofSeconds(1));

    launched.destroyForcibly();

    assertThat(goneWithin(child, Duration.ofSeconds(5)))
        .isTrue();
    assertThat(direct.waitFor(5, TimeUnit.SECONDS))
        .isTrue();
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void failedWalkInCloseStillStopsTheDirectProcessAndRunsEveryStepCarryingTheFailureOnce(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    ScriptedProcess direct = new ScriptedProcess(true, SandboxedProcessTreeTest::failingWalk);
    SandboxedProcess launched = launched(launcher, direct, Duration.ofMillis(100));

    Throwable thrown = catchThrowable(launched::close);

    assertThat(direct.terminated.get() + direct.killed.get())
        .isPositive();
    assertThat(thrown)
        .isNull();
    assertThat(delivered)
        .filteredOn(line -> line.startsWith(launcher == SandboxedLauncherKind.MAC ? "the stop of macOS session" : "the TERM round"))
        .singleElement()
        .asString()
        .contains(WALK_FAILURE.getMessage());
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void failedWalkInDestroyOnMacStillAsksTheDirectProcessToStop() throws Exception {
    ScriptedProcess direct = new ScriptedProcess(true, SandboxedProcessTreeTest::failingWalk);
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, direct, Duration.ofMillis(100));

    Throwable thrown = catchThrowable(launched::destroy);

    assertThat(direct.terminated)
        .hasValue(1);
    assertThat(thrown)
        .isSameAs(WALK_FAILURE);
  }

  @Test
  void failedWalkInDestroyOnLinuxAsksTheDirectProcessAndIsNeverThrownByTheForcedDestroy() throws Exception {
    ScriptedProcess direct = new ScriptedProcess(true, SandboxedProcessTreeTest::failingWalk);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(60));

    Throwable byTheDestroy = catchThrowable(launched::destroy);
    Throwable byTheForcedDestroy = catchThrowable(launched::destroyForcibly);

    assertThat(direct.terminated)
        .hasValue(1);
    assertThat(byTheDestroy)
        .isNull();
    assertThat(byTheForcedDestroy)
        .isNull();
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void failedWalkInForcedDestroyStillKillsTheDirectProcess(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    ScriptedProcess direct = new ScriptedProcess(true, SandboxedProcessTreeTest::failingWalk);
    SandboxedProcess launched = launched(launcher, direct, Duration.ofMillis(100));

    Throwable thrown = catchThrowable(launched::destroyForcibly);

    assertThat(direct.killed)
        .hasValue(1);
    assertThat(thrown)
        .isSameAs(launcher == SandboxedLauncherKind.MAC ? WALK_FAILURE : null);
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void oneHandleThatThrowsLeavesTheOtherHandlesAndTheDirectProcessReached(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    IllegalStateException refusal = new IllegalStateException("that signal failed");
    List<String> reached = new ArrayList<>();
    ProcessHandle refusing = handle("first", reached, refusal);
    ProcessHandle obeying = handle("second", reached, null);
    ScriptedProcess direct = new ScriptedProcess(true, () -> Stream.of(refusing, obeying));
    SandboxedProcess launched = launched(launcher, direct, Duration.ofMillis(100));

    catchThrowable(launched::destroy);
    Throwable forced = catchThrowable(launched::destroyForcibly);

    assertThat(forced)
        .isSameAs(launcher == SandboxedLauncherKind.MAC ? refusal : null);
    assertThat(reached)
        .containsExactlyElementsOf(launcher == SandboxedLauncherKind.MAC ? List.of("destroy first", "destroy second",
            "destroyForcibly first", "destroyForcibly second") : List.of("destroy first", "destroy second"));
    assertThat(direct.killed)
        .hasValue(1);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void failedTermInDestroyOnMacIsThrownByThatDestroy() throws Exception {
    IllegalStateException refusal = new IllegalStateException("that signal failed");
    ProcessHandle refusing = handle("first", new ArrayList<>(), refusal);
    ScriptedProcess direct = new ScriptedProcess(true, () -> Stream.of(refusing));
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, direct, Duration.ofMillis(100));

    assertThat(catchThrowable(launched::destroy))
        .isSameAs(refusal);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void forcedDestroyDuringTheClosesListingOnMacIsFollowedByNoTermFromThatListing() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> !order.events.contains("KILL payload"));
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, order.direct(() -> true, walk -> {
      if (walk == 0) {
        held.countDown();
        awaitThroughInterrupts(release);
      }
      return Stream.of(payload);
    }), Duration.ofMillis(300));
    final Thread closing = daemon(launched::close);
    held.await(5, TimeUnit.SECONDS);
    Thread forcing = daemon(launched::destroyForcibly);
    forcing.join(Duration.ofSeconds(5));

    release.countDown();
    closing.join(Duration.ofSeconds(5));

    assertThat(order.events)
        .contains("WALK kill");
    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void destroyOnMacDuringForcedKillSendsNoTerm() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    CountDownLatch killWalking = new CountDownLatch(1);
    CountDownLatch destroyed = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, order.direct(() -> true, walk -> {
      if (walk == SignalOrder.KILL_WALK) {
        killWalking.countDown();
        awaitAtMost(destroyed, Duration.ofSeconds(1));
      }
      return Stream.of(payload);
    }), Duration.ofSeconds(60));
    Thread forcing = daemon(launched::destroyForcibly);
    killWalking.await(5, TimeUnit.SECONDS);

    Throwable thrown = catchThrowable(launched::destroy);
    destroyed.countDown();
    forcing.join(Duration.ofSeconds(5));

    assertThat(thrown)
        .isNull();
    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void destroyOnMacDuringTheClosesKillSendsNoTerm() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> !order.events.contains("KILL payload"));
    CountDownLatch killWalking = new CountDownLatch(1);
    CountDownLatch destroyed = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, order.direct(() -> true, walk -> {
      if (walk == SignalOrder.KILL_WALK) {
        killWalking.countDown();
        awaitAtMost(destroyed, Duration.ofSeconds(1));
      }
      return Stream.of(payload);
    }), Duration.ofMillis(100));
    final Thread closing = daemon(launched::close);
    killWalking.await(5, TimeUnit.SECONDS);

    catchThrowable(launched::destroy);
    destroyed.countDown();
    closing.join(Duration.ofSeconds(5));

    assertThat(order.events)
        .contains("TERM payload", "KILL payload");
    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void destroyOnMacDuringTheClosesGracefulWaitStillSendsItsTerm() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> !order.events.contains("KILL payload"));
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, order.direct(() -> true, walk -> Stream.of(payload)),
        Duration.ofSeconds(60));
    final Thread closing = daemon(launched::close);
    awaitTerms(order, "TERM payload", 1);

    launched.destroy();
    launched.destroyForcibly();
    closing.join(Duration.ofSeconds(5));

    assertThat(order.termsPerTarget())
        .containsEntry("TERM payload", 2L);
    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void secondDestroyOnMacSendsItsOwnTermRound() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, order.direct(() -> true, walk -> Stream.of(payload)),
        Duration.ofMillis(100));

    launched.destroy();
    launched.destroy();

    assertThat(order.termsPerTarget())
        .containsEntry("TERM payload", 2L)
        .containsEntry("TERM direct", 2L);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void closeOnMacAfterForcedDestroySendsNoTerm() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    SandboxedProcess launched = launched(SandboxedLauncherKind.MAC, order.direct(() -> true, walk -> Stream.of(payload)),
        Duration.ofMillis(100));

    launched.destroyForcibly();
    launched.close();

    assertThat(order.events)
        .contains("KILL payload")
        .noneMatch(event -> event.startsWith("TERM"));
  }

  @Test
  void failedTermOfTheDestroysFirstListingIsDeliveredOnceByTheCloseAndNeverThrown() throws Exception {
    IllegalStateException refusal = new IllegalStateException("that signal failed");
    ProcessHandle refusing = (ProcessHandle) Proxy.newProxyInstance(ProcessHandle.class.getClassLoader(),
        new Class<?>[] {ProcessHandle.class}, (proxy, method, arguments) -> switch (method.getName()) {
          case "destroy" -> throw refusal;
          case "destroyForcibly", "isAlive" -> true;
          case "pid" -> 401L;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == arguments[0];
          case "toString" -> "first";
          default -> throw new UnsupportedOperationException(method.getName());
        });
    ScriptedProcess direct = new ScriptedProcess(true, () -> Stream.of(refusing));
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofMillis(100));
    Thread.currentThread()
        .interrupt();

    Throwable byTheDestroy = catchThrowable(launched::destroy);
    boolean destroyKeptTheInterrupt = Thread.interrupted();
    Throwable byTheClose = catchThrowable(launched::close);
    Throwable byLaterClose = catchThrowable(launched::close);

    assertThat(byTheDestroy)
        .isNull();
    assertThat(destroyKeptTheInterrupt)
        .isTrue();
    assertThat(byTheClose)
        .isNull();
    assertThat(byLaterClose)
        .isNull();
    assertThat(delivered)
        .filteredOn(line -> line.startsWith("the TERM round"))
        .singleElement()
        .asString()
        .contains(refusal.getMessage());
  }

  @Test
  void listingFailureOfTheCloseThatForcedDestroyFollowsIsThrownByNeither() throws Exception {
    SignalOrder order = new SignalOrder();
    IllegalStateException failure = new IllegalStateException("the first listing failed");
    ProcessHandle payload = order.handle("payload", () -> !order.events.contains("KILL direct"));
    CountDownLatch failed = new CountDownLatch(1);
    CountDownLatch forced = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk == SignalOrder.KILL_WALK) {
        return Stream.empty();
      }
      if (walk == 0) {
        throw failure;
      }
      failed.countDown();
      awaitThroughInterrupts(forced);
      return Stream.of(payload);
    }), HOLDS_SEVERAL_LATE_POLLS);
    AtomicReference<Throwable> byTheClose = new AtomicReference<>();
    final Thread closing = daemon(() -> byTheClose.set(catchThrowable(launched::close)));
    failed.await(5, TimeUnit.SECONDS);

    Throwable byTheForcedDestroy = catchThrowable(launched::destroyForcibly);
    forced.countDown();
    closing.join(Duration.ofSeconds(5));

    assertThat(byTheForcedDestroy)
        .isNull();
    assertThat(byTheClose.get())
        .isNull();
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void interruptArrivingAnywhereInTheCloseIsKept(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    List<Long> lostAtMicros = new ArrayList<>();
    for (int run = 0; run < 1500; run++) {
      SandboxedProcess launched = launched(launcher, new ScriptedProcess(false, Stream::empty), Duration.ofMillis(100));
      AtomicBoolean kept = new AtomicBoolean();
      CountDownLatch sent = new CountDownLatch(1);
      CountDownLatch going = new CountDownLatch(1);
      Thread closer = Thread.ofPlatform()
          .start(() -> {
            going.countDown();
            catchThrowable(launched::close);
            awaitThroughInterrupts(sent);
            kept.set(Thread.currentThread()
                .isInterrupted());
          });
      going.await();
      long afterMicros = ThreadLocalRandom.current()
          .nextLong(0, 3000);
      long until = System.nanoTime() + TimeUnit.MICROSECONDS.toNanos(afterMicros);
      while (System.nanoTime() - until < 0) {
        Thread.onSpinWait();
      }
      closer.interrupt();
      sent.countDown();
      closer.join(Duration.ofSeconds(10));
      if (!kept.get()) {
        lostAtMicros.add(afterMicros);
      }
    }

    assertThat(lostAtMicros)
        .isEmpty();
  }

  @ParameterizedTest
  @EnumSource(SandboxedLauncherKind.class)
  void processNoLongerAliveWalksNothing(SandboxedLauncherKind launcher) throws Exception {
    launcher.requireItsOs();
    ScriptedProcess direct = new ScriptedProcess(false, SandboxedProcessTreeTest::failingWalk);
    SandboxedProcess launched = launched(launcher, direct, Duration.ofMillis(100));

    assertThat(catchThrowable(launched::destroyForcibly))
        .isNull();
    assertThat(catchThrowable(launched::destroy))
        .isNull();
    assertThat(direct.walks)
        .hasValue(0);
  }

  @Test
  void destroyKeepsListingAfterItReturnedAndStopsWithTheGracefulTime() throws Exception {
    ScriptedProcess direct = new ScriptedProcess(true, Stream::empty);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(1));

    launched.destroy();
    final int listedWhenItReturned = direct.walks.get();
    SandboxedPayloadRows.pause(Duration.ofMillis(2500));
    final int listedByTheGracefulTime = direct.walks.get();
    SandboxedPayloadRows.pause(Duration.ofMillis(500));

    assertThat(listedByTheGracefulTime)
        .isGreaterThan(listedWhenItReturned + 1);
    assertThat(direct.walks)
        .hasValue(listedByTheGracefulTime);
  }

  @Test
  void closeAfterDestroyLeavesNoListingGoingOnceItReturns() throws Exception {
    ScriptedProcess direct = new ScriptedProcess(true, Stream::empty);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(1));
    launched.destroy();
    awaitWalks(direct, 2);

    launched.close();
    final int listedWhenItReturned = direct.walks.get();
    SandboxedPayloadRows.pause(Duration.ofMillis(500));

    assertThat(direct.walks)
        .hasValue(listedWhenItReturned);
  }

  @Test
  void forcedDestroyAfterDestroyReturnsWithinOneSecondAndLeavesNoListingGoing() throws Exception {
    ScriptedProcess direct = new ScriptedProcess(true, Stream::empty);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(60));
    launched.destroy();
    awaitWalks(direct, 2);

    long started = System.nanoTime();
    launched.destroyForcibly();
    Duration took = Duration.ofNanos(System.nanoTime() - started);
    final int listedWhenItReturned = direct.walks.get();
    SandboxedPayloadRows.pause(Duration.ofMillis(500));

    assertThat(took)
        .isLessThan(Duration.ofSeconds(1));
    assertThat(direct.walks)
        .hasValue(listedWhenItReturned);
  }

  @Test
  void destroysListingEndsOnceItsFollowUpHasListedRatherThanWithTheGracefulTime() throws Exception {
    ProcessHandle payload = liveHandle("payload", new CopyOnWriteArrayList<>());
    ScriptedProcess direct = new ScriptedProcess(true, () -> Stream.of(payload));
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(60));

    launched.destroy();
    awaitWalks(direct, 2);
    SandboxedPayloadRows.pause(Duration.ofMillis(500));
    final int listedOnceSettled = direct.walks.get();
    SandboxedPayloadRows.pause(Duration.ofMillis(1500));

    assertThat(direct.walks)
        .hasValue(listedOnceSettled);
  }

  @Test
  void secondDestroyWhileTheFirstStillListsSendsNoTermOfItsOwn() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> walk < 3 ? Stream.empty()
        : Stream.of(payload)), Duration.ofSeconds(2));

    launched.destroy();
    launched.destroy();
    SandboxedPayloadRows.pause(Duration.ofMillis(1000));

    assertThat(order.termsPerTarget())
        .containsExactly(Map.entry("TERM payload", 1L));
  }

  @Test
  void destroysListingEndsWhenTheDirectProcessEnds() throws Exception {
    AtomicBoolean ended = new AtomicBoolean();
    ScriptedProcess direct = new ScriptedProcess(() -> !ended.get(), Stream::empty);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(60));
    launched.destroy();
    awaitWalks(direct, 2);

    ended.set(true);
    SandboxedPayloadRows.pause(Duration.ofMillis(300));
    final int listedOnceEnded = direct.walks.get();
    SandboxedPayloadRows.pause(Duration.ofMillis(500));

    assertThat(direct.walks)
        .hasValue(listedOnceEnded);
  }

  @Test
  void failureOfTheDestroysLaterListingIsNotThrownByTheForcedDestroy() throws Exception {
    SignalOrder order = new SignalOrder();
    IllegalStateException failure = new IllegalStateException("the destroy's later listing failed");
    OrderedProcess direct = order.direct(() -> true, walk -> laterListingFails(walk, failure));
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(60));
    launched.destroy();
    awaitListings(order, 2);

    Throwable thrown = catchThrowable(launched::destroyForcibly);

    assertThat(thrown)
        .isNull();
    assertThat(direct.killed)
        .isTrue();
  }

  @Test
  void errorTheDestroysLaterListingMeetsIsThrownByTheForcedDestroyAndNeverUncaught() throws Exception {
    SignalOrder order = new SignalOrder();
    StubError failure = new StubError();
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk >= 1) {
        throw failure;
      }
      return Stream.empty();
    }), Duration.ofSeconds(60));
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    Thread.setDefaultUncaughtExceptionHandler((thread, thrown) -> uncaught.add(thrown));
    Throwable thrown;
    try {
      launched.destroy();
      awaitListings(order, 2);
      thrown = catchThrowable(launched::destroyForcibly);
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(uncaught)
        .isEmpty();
  }

  @Test
  void closeAfterDestroyContinuesItsTermAndSendsNoTermToHelperTheTrapStartedOnIt() throws Exception {
    List<String> signalled = new CopyOnWriteArrayList<>();
    ProcessHandle payload = liveHandle("payload", signalled);
    ProcessHandle trapHelper = liveHandle("trap-helper", signalled);
    AtomicInteger walks = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(true, () -> walks.getAndIncrement() == 0 ? Stream.of(payload)
        : Stream.of(payload, trapHelper));
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofMillis(300));
    launched.destroy();
    SandboxedPayloadRows.pause(Duration.ofMillis(100));

    launched.close();

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy payload");
  }

  @Test
  void destroysListingThatReachesThePayloadOnceTheKillHasBegunSendsItNoTerm() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    AtomicBoolean killBegan = new AtomicBoolean();
    CountDownLatch listedSinceTheKillBegan = new CountDownLatch(1);
    CountDownLatch listingAgain = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk == SignalOrder.KILL_WALK) {
        killBegan.set(true);
        awaitAtMost(listedSinceTheKillBegan, Duration.ofSeconds(1));
        return Stream.empty();
      }
      if (walk >= 1) {
        listingAgain.countDown();
      }
      if (killBegan.get()) {
        listedSinceTheKillBegan.countDown();
        return Stream.of(payload);
      }
      return Stream.empty();
    }), Duration.ofSeconds(60));
    launched.destroy();
    listingAgain.await(5, TimeUnit.SECONDS);

    catchThrowable(launched::destroyForcibly);

    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  void failureOfTheDestroysLaterListingIsDeliveredByTheCloseThatFollowsOnceThePayloadHasEnded() throws Exception {
    SignalOrder order = new SignalOrder();
    IllegalStateException failure = new IllegalStateException("the destroy's later listing failed");
    AtomicBoolean ended = new AtomicBoolean();
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> !ended.get(),
        walk -> laterListingFails(walk, failure)), Duration.ofSeconds(60));
    launched.destroy();
    awaitListings(order, 2);
    ended.set(true);
    SandboxedPayloadRows.pause(Duration.ofMillis(300));

    Throwable thrown = catchThrowable(launched::close);

    assertThat(thrown)
        .isNull();
    assertThat(delivered)
        .filteredOn(line -> line.startsWith("the TERM round"))
        .singleElement()
        .asString()
        .contains(failure.getMessage());
  }

  @Test
  void secondDestroyAfterTheFirstThreadEndedSendsNoTermOfItsOwn() throws Exception {
    List<String> signalled = new CopyOnWriteArrayList<>();
    ProcessHandle payload = liveHandle("payload", signalled);
    ProcessHandle trapHelper = liveHandle("trap-helper", signalled);
    AtomicInteger walks = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(true, () -> walks.getAndIncrement() == 0 ? Stream.of(payload)
        : Stream.of(payload, trapHelper));
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofMillis(300));
    launched.destroy();
    SandboxedPayloadRows.pause(Duration.ofMillis(100));

    launched.destroy();
    SandboxedPayloadRows.pause(Duration.ofMillis(100));

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy payload");
  }

  @Test
  void destroyDuringTheCloseSendsNoTermOfItsOwn() throws Exception {
    List<String> signalled = new CopyOnWriteArrayList<>();
    ProcessHandle payload = liveHandle("payload", signalled);
    ProcessHandle trapHelper = liveHandle("trap-helper", signalled);
    AtomicInteger walks = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(true, () -> walks.getAndIncrement() == 0 ? Stream.of(payload)
        : Stream.of(payload, trapHelper));
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofMillis(400));
    Thread closing = Thread.ofPlatform()
        .start(launched::close);
    SandboxedPayloadRows.pause(Duration.ofMillis(100));

    launched.destroy();
    closing.join(Duration.ofSeconds(5));

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy payload");
  }

  @Test
  void secondCloseDuringTheFirstClosesListingSendsNoTermOfItsOwn() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    ProcessHandle trapHelper = order.handle("trap-helper", () -> true);
    CountDownLatch firstListingHeld = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk == 0) {
        firstListingHeld.countDown();
        awaitThroughInterrupts(release);
        return Stream.of(payload);
      }
      return Stream.of(payload, trapHelper);
    }), Duration.ofMillis(300));
    final Thread first = daemon(launched::close);
    firstListingHeld.await(5, TimeUnit.SECONDS);
    final Thread second = daemon(launched::close);
    SandboxedPayloadRows.pause(Duration.ofMillis(100));

    release.countDown();
    first.join(Duration.ofSeconds(5));
    second.join(Duration.ofSeconds(5));

    assertThat(order.termsPerTarget())
        .containsExactly(Map.entry("TERM payload", 1L));
  }

  @Test
  void secondCloseReturnsOnlyAfterTheFirstAndNothingIsListedOnceTheFirstReturned() throws Exception {
    SignalOrder order = new SignalOrder();
    AtomicReference<Thread> second = new AtomicReference<>();
    AtomicBoolean released = new AtomicBoolean();
    AtomicBoolean releasedAtTheSecondsReturn = new AtomicBoolean();
    SandboxedProcess launched = launchedOnLinux(order.direct(() -> true, walk -> Stream.empty()), Duration.ofMillis(300),
        message -> {}, () -> {
          awaitWaitingOrEnded(second);
          released.set(true);
        }, ProcFsView.onThisHost());
    final Thread first = daemon(() -> {
      launched.close();
      order.events.add("RETURNED first");
    });
    while (!order.events.contains("WALK list")) {
      Thread.onSpinWait();
    }
    second.set(daemon(() -> {
      launched.close();
      releasedAtTheSecondsReturn.set(released.get());
      order.events.add("RETURNED second");
    }));

    first.join(Duration.ofSeconds(10));
    second.get()
        .join(Duration.ofSeconds(10));
    List<String> events = List.copyOf(order.events);

    assertThat(releasedAtTheSecondsReturn)
        .isTrue();
    assertThat(events.subList(events.indexOf("RETURNED first"), events.size()))
        .noneMatch(event -> event.startsWith("WALK"));
  }

  private static void awaitWaitingOrEnded(AtomicReference<Thread> thread) {
    long deadline = System.nanoTime() + Duration.ofSeconds(5)
        .toNanos();
    while (System.nanoTime() - deadline < 0) {
      Thread waiting = thread.get();
      if (waiting != null && Set.of(Thread.State.WAITING, Thread.State.TERMINATED)
          .contains(waiting.getState())) {
        return;
      }
      Thread.onSpinWait();
    }
  }

  @Test
  void destroyRacingTheStartOfCloseGivesEachTargetOneTermAndNoneToTheHelper() throws Exception {
    List<List<String>> secondRounds = new ArrayList<>();
    for (int round = 0; round < 400; round++) {
      SignalOrder order = new SignalOrder();
      long born = System.nanoTime();
      BooleanSupplier alive = () -> System.nanoTime() - born < TimeUnit.MILLISECONDS.toNanos(60);
      ProcessHandle payload = order.handle("payload", alive);
      ProcessHandle trapHelper = order.handle("trap-helper", alive);
      SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(alive, walk -> {
        if (walk == 0) {
          SandboxedPayloadRows.pause(Duration.ofMillis(30));
          return Stream.of(payload);
        }
        return Stream.of(payload, trapHelper);
      }), Duration.ofMillis(300));
      long jitter = TimeUnit.MICROSECONDS.toNanos(round % 60);
      CountDownLatch ready = new CountDownLatch(1);
      AtomicLong go = new AtomicLong(Long.MAX_VALUE);
      final Thread destroyer = daemon(() -> {
        ready.countDown();
        while (System.nanoTime() - go.get() < jitter) {
          Thread.onSpinWait();
        }
        launched.destroy();
      });
      ready.await();
      go.set(System.nanoTime());
      catchThrowable(launched::close);
      destroyer.join(Duration.ofSeconds(5));
      if (order.termedMoreThanOnceOr("trap-helper")) {
        secondRounds.add(List.copyOf(order.events));
      }
    }

    assertThat(secondRounds)
        .isEmpty();
  }

  @Test
  void secondCloseAfterTheFirstCloseOfAnExitedPayloadReturns() throws Exception {
    SignalOrder order = new SignalOrder();
    AtomicBoolean alive = new AtomicBoolean(true);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(alive::get, walk -> Stream.empty()),
        Duration.ofMillis(300));
    alive.set(false);
    catchThrowable(launched::close);

    assertThat(stackOfCallStillRunning(launched::close))
        .isEmpty();
  }

  @Test
  void closeAfterForcedDestroyReturns() throws Exception {
    SignalOrder order = new SignalOrder();
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> Stream.empty()),
        Duration.ofMillis(300));
    catchThrowable(launched::destroyForcibly);

    assertThat(stackOfCallStillRunning(launched::close))
        .isEmpty();
  }

  @Test
  void closeAfterDestroyOfAnExitedPayloadReturns() throws Exception {
    SignalOrder order = new SignalOrder();
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> false, walk -> Stream.empty()),
        Duration.ofMillis(300));
    catchThrowable(launched::destroy);

    assertThat(stackOfCallStillRunning(launched::close))
        .isEmpty();
  }

  @Test
  void forcedDestroyDuringTheClosesFirstListingIsFollowedByNoTermFromThatListing() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk == 0) {
        held.countDown();
        awaitThroughInterrupts(release);
      }
      return Stream.of(payload);
    }), Duration.ofMillis(300));
    final Thread closing = daemon(launched::close);
    held.await(5, TimeUnit.SECONDS);
    Thread forcing = daemon(launched::destroyForcibly);
    SandboxedPayloadRows.pause(Duration.ofMillis(100));

    release.countDown();
    forcing.join(Duration.ofSeconds(5));
    closing.join(Duration.ofSeconds(5));

    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  void closesFollowUpSendsNoTermOnceForcedDestroyHasBegunItsKill() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    ProcessHandle forkedBefore = order.handle("forked-before-the-term", () -> true);
    CountDownLatch followingUp = new CountDownLatch(1);
    CountDownLatch killWalking = new CountDownLatch(1);
    OrderedProcess direct = order.direct(() -> true, walk -> {
      if (walk == 0) {
        return Stream.of(payload);
      }
      followingUp.countDown();
      awaitThroughInterrupts(killWalking);
      return Stream.of(payload, forkedBefore);
    });
    SessionEnd end = NoNamespace.endOf(new FakeInitPidfd(order.events, () -> PollOutcome.READABLE, () -> {
      killWalking.countDown();
      long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(300);
      while (!order.events.contains("TERM forked-before-the-term") && System.nanoTime() - deadline < 0) {
        SandboxedPayloadRows.pause(Duration.ofMillis(5));
      }
      return KillAnswer.SENT;
    }));
    SandboxedProcess launched = launchedOnLinux(direct, Duration.ofSeconds(2), message -> {}, () -> {}, STARTED_BEFORE_THE_TERM, end);
    Thread closing = daemon(launched::close);
    followingUp.await(5, TimeUnit.SECONDS);

    Thread forcing = daemon(launched::destroyForcibly);
    forcing.join(Duration.ofSeconds(5));
    closing.join(Duration.ofSeconds(5));

    assertThat(order.events)
        .contains("KILL init");
    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  void forcedDestroyKillsWithoutWaitingForTheDestroysListingInProgress() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk == 1) {
        held.countDown();
        awaitThroughInterrupts(release);
      }
      return Stream.empty();
    }), Duration.ofSeconds(5));
    launched.destroy();
    held.await(5, TimeUnit.SECONDS);
    Thread forcing = daemon(launched::destroyForcibly);
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    while (!order.events.contains("KILL direct") && System.nanoTime() - deadline < 0) {
      Thread.onSpinWait();
    }
    final List<String> beforeTheListingEnded = List.copyOf(order.events);

    release.countDown();
    forcing.join(Duration.ofSeconds(5));

    assertThat(beforeTheListingEnded)
        .contains("KILL direct")
        .endsWith("KILL direct");
  }

  @Test
  void listingFailureOfTheClosesFirstListingIsDeliveredOnceWhenForcedDestroyComesDuringIt() throws Exception {
    SignalOrder order = new SignalOrder();
    IllegalStateException failure = new IllegalStateException("the first listing failed");
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk == 0) {
        held.countDown();
        awaitThroughInterrupts(release);
        throw failure;
      }
      return Stream.empty();
    }), Duration.ofMillis(300));
    AtomicReference<Throwable> byTheClose = new AtomicReference<>();
    AtomicReference<Throwable> byTheForcedDestroy = new AtomicReference<>();
    final Thread closing = daemon(() -> byTheClose.set(catchThrowable(launched::close)));
    held.await(5, TimeUnit.SECONDS);
    Thread forcing = daemon(() -> byTheForcedDestroy.set(catchThrowable(launched::destroyForcibly)));
    SandboxedPayloadRows.pause(Duration.ofMillis(100));

    release.countDown();
    forcing.join(Duration.ofSeconds(5));
    closing.join(Duration.ofSeconds(5));

    assertThat(Stream.of(byTheForcedDestroy.get(), byTheClose.get()))
        .containsOnlyNulls();
    assertThat(delivered)
        .filteredOn(line -> line.startsWith("the TERM round"))
        .singleElement()
        .asString()
        .contains(failure.getMessage());
  }

  @Test
  void forcedDestroyOnInterruptedThreadKillsAndKeepsTheStatus() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    SandboxedProcess launched = launchedOnLinux(order.direct(() -> true, walk -> Stream.of(payload)), Duration.ofSeconds(60),
        message -> {}, () -> {}, ProcFsView.onThisHost(), NoNamespace.endOf(new FakeInitPidfd(order.events, () -> PollOutcome.READABLE,
            () -> KillAnswer.SENT)));
    launched.destroy();
    awaitListings(order, 2);
    Thread.currentThread()
        .interrupt();

    Throwable thrown = catchThrowable(launched::destroyForcibly);
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isNull();
    assertThat(kept)
        .isTrue();
    assertThat(order.events)
        .contains("KILL init", "KILL direct");
  }

  @Test
  void forcedDestroyDuringTheDestroysOwnFirstListingKillsAtOnceAndNoTermFollows() throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    CountDownLatch held = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, order.direct(() -> true, walk -> {
      if (walk == 0) {
        held.countDown();
        awaitThroughInterrupts(release);
      }
      return Stream.of(payload);
    }), Duration.ofSeconds(5));
    final Thread destroying = daemon(launched::destroy);
    held.await(5, TimeUnit.SECONDS);
    final Thread forcing = daemon(launched::destroyForcibly);
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    while (!order.events.contains("KILL direct") && System.nanoTime() - deadline < 0) {
      Thread.onSpinWait();
    }
    final List<String> beforeTheListingEnded = List.copyOf(order.events);

    release.countDown();
    forcing.join(Duration.ofSeconds(5));
    destroying.join(Duration.ofSeconds(5));

    assertThat(beforeTheListingEnded)
        .contains("KILL direct");
    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  @Test
  void secondForcedDestroyWalksNothingAndThrowsNothing() throws Exception {
    ScriptedProcess direct = new ScriptedProcess(true, Stream::empty);
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(60));
    launched.destroyForcibly();
    final int walkedByTheFirst = direct.walks.get();

    Throwable thrown = catchThrowable(launched::destroyForcibly);

    assertThat(thrown)
        .isNull();
    assertThat(direct.walks)
        .hasValue(walkedByTheFirst);
  }

  @Test
  void askingIsToldWhatTheTermWillReachBeforeTheLastPidIsRead() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 400);
    ProcessHandle payload = liveHandle("payload", events, 401);
    ScriptedProcess direct = new ScriptedProcess(true, () -> Stream.of(init, payload));

    CloseRound.close(sessions, direct, Duration.ofMillis(100), new ProcessView() {
      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(100);
      }

      @Override
      public OptionalLong lastPid() {
        events.add("lastPid read");
        return OptionalLong.of(500);
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }

      @Override
      public void asking(List<ProcessHandle> handles) {
        events.add("asking " + handles);
      }
    });

    assertThat(events.subList(0, 4))
        .containsExactly("asking [init, payload]", "lastPid read", "destroy init", "destroy payload");
  }

  @Test
  void viewIsToldOfNoTermThatWasNeverSent() {
    List<String> told = new CopyOnWriteArrayList<>();
    ProcessHandle refusing = refusingHandle("refusing", 7001);
    ProcessHandle refusingInTheFollowUp = refusingHandle("refusing-in-the-follow-up", 7002);
    AtomicInteger walks = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(() -> walks.get() < 3, () -> walks.incrementAndGet() == 1 ? Stream.of(refusing)
        : Stream.of(refusing, refusingInTheFollowUp));
    ProcessView view = new ProcessView() {
      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(50);
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.empty();
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }

      @Override
      public void termSent(ProcessHandle handle) {
        told.add("termSent " + handle);
      }

      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return false;
      }
    };

    CloseRound.close(sessions, direct, Duration.ofMillis(100), view);

    assertThat(walks)
        .hasValueGreaterThanOrEqualTo(2);
    assertThat(told)
        .isEmpty();
  }

  private static ProcessHandle refusingHandle(String name, long pid) {
    return (ProcessHandle) Proxy.newProxyInstance(ProcessHandle.class.getClassLoader(), new Class<?>[] {ProcessHandle.class},
        (proxy, method, arguments) -> switch (method.getName()) {
          case "destroy", "destroyForcibly" -> false;
          case "isAlive" -> true;
          case "pid" -> pid;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == arguments[0];
          case "toString" -> name;
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }

  @Test
  void viewIsToldOfEachTermRightAfterItIsSentOnTheFirstListingAndTheFollowUp() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 400);
    ProcessHandle payload = liveHandle("payload", events, 401);
    ProcessHandle forkedBefore = liveHandle("forked-before-the-term", events, 450);
    ScriptedProcess direct = listing(List.of(init, payload), List.of(init, payload, forkedBefore));
    ProcessView view = new ProcessView() {
      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(100);
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.of(500);
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }

      @Override
      public void termSent(ProcessHandle handle) {
        events.add("termSent " + handle);
      }

      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }
    };

    CloseRound.close(sessions, direct, HOLDS_SEVERAL_LATE_POLLS, view);

    assertThat(events)
        .filteredOn(event -> !event.startsWith("destroyForcibly"))
        .containsExactly("destroy init", "termSent init", "destroy payload", "termSent payload", "destroy forked-before-the-term",
            "termSent forked-before-the-term");
  }

  @Test
  void pidWrapBetweenTheFirstReadAndTheFollowUpListingIsSeenByTheSecondRead() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 4_194_290);
    ProcessHandle payload = liveHandle("payload", events, 4_194_291);
    ProcessHandle wrappedTrapHelper = liveHandle("wrapped-trap-helper", events, 301);
    AtomicInteger walks = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(true, () -> walks.getAndIncrement() == 0 ? Stream.of(init, payload)
        : Stream.of(init, payload, wrappedTrapHelper));

    CloseRound.close(sessions, direct, HOLDS_SEVERAL_LATE_POLLS, lastPidAfterTheWalks(walks, 2, 4_194_303, 305, init));

    assertThat(events)
        .doesNotContain("destroy wrapped-trap-helper");
  }

  @Test
  void secondPidReadThatFailsIsNoWrapSoThePidOrderStillDecides() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 4_194_290);
    ProcessHandle payload = liveHandle("payload", events, 4_194_291);
    ProcessHandle wrappedTrapHelper = liveHandle("wrapped-trap-helper", events, 301);
    AtomicInteger walks = new AtomicInteger();
    AtomicInteger reads = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(true, () -> walks.getAndIncrement() == 0 ? Stream.of(init, payload)
        : Stream.of(init, payload, wrappedTrapHelper));
    ProcessView secondReadFails = new ProcessView() {
      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(100);
      }

      @Override
      public OptionalLong lastPid() {
        return reads.getAndIncrement() == 0 ? OptionalLong.of(4_194_303) : OptionalLong.empty();
      }

      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }
    };

    CloseRound.close(sessions, direct, HOLDS_SEVERAL_LATE_POLLS, secondReadFails);

    assertThat(events)
        .contains("destroy wrapped-trap-helper");
  }

  @Test
  void failedFollowUpIsListedAgainAtTheBackOffIntervalAndNotAtEveryPass() {
    ProcessHandle init = liveHandle("init", new CopyOnWriteArrayList<>(), 400);
    ProcessHandle payload = liveHandle("payload", new CopyOnWriteArrayList<>(), 401);
    AtomicLong clock = new AtomicLong();
    List<Long> walkedAtMillis = new ArrayList<>();
    ScriptedProcess direct = new ScriptedProcess(true, () -> {
      walkedAtMillis.add(TimeUnit.NANOSECONDS.toMillis(clock.get()));
      if (walkedAtMillis.size() == 1) {
        return Stream.of(init, payload);
      }
      throw new IllegalStateException("every listing after the first fails");
    });
    BeyondTheInit round = new BeyondTheInit(direct, new ArrayList<>(), handle -> handle == init, NO_START_TIMES, clock::get);

    ProcessTree.askTheFirstListing(round);
    passEveryMillisecond(round, clock, 1000);

    assertThat(walkedAtMillis)
        .containsExactly(0L, 20L, 30L, 50L, 90L, 170L, 330L, 490L, 650L, 810L, 970L);
  }

  @Test
  void followUpFailureStaysWhenTheListingThatRetriesItHoldsNothingPastTheInit() {
    ProcessHandle init = liveHandle("init", new CopyOnWriteArrayList<>(), 400);
    ProcessHandle payload = liveHandle("payload", new CopyOnWriteArrayList<>(), 401);
    IllegalStateException failure = new IllegalStateException("the follow-up listing failed");
    AtomicInteger walks = new AtomicInteger();
    AtomicLong clock = new AtomicLong();
    ScriptedProcess direct = new ScriptedProcess(true, () -> switch (walks.getAndIncrement()) {
      case 0 -> Stream.of(init, payload);
      case 1 -> throw failure;
      default -> Stream.of(init);
    });
    BeyondTheInit round = new BeyondTheInit(direct, new ArrayList<>(), handle -> handle == init, NO_START_TIMES, clock::get);

    ProcessTree.askTheFirstListing(round);
    passEveryMillisecond(round, clock, 300);

    assertThat(round.failure())
        .isSameAs(failure);
  }

  @Test
  void closeAfterDestroyWhoseFollowUpHasEndedStillForcesWhatOutlivedTheTerm() throws Exception {
    List<String> signalled = new CopyOnWriteArrayList<>();
    ProcessHandle payload = liveHandle("payload", signalled, 401);
    ScriptedProcess direct = new ScriptedProcess(true, () -> Stream.of(payload));
    SandboxedProcess launched = launchedOnLinux(direct, Duration.ofMillis(300), message -> {}, () -> {}, ProcFsView.onThisHost(),
        NoNamespace.endOf(new FakeInitPidfd(signalled, () -> PollOutcome.READABLE, () -> KillAnswer.SENT)));
    launched.destroy();
    awaitWalks(direct, 2);
    SandboxedPayloadRows.pause(Duration.ofMillis(200));

    launched.close();

    assertThat(direct.killed)
        .hasPositiveValue();
    assertThat(signalled)
        .contains("KILL init");
  }

  @Test
  void roundFailureIsDeliveredOnceAndNotAgainByLaterClose() throws Exception {
    IllegalStateException failure = new IllegalStateException("every listing failed");
    ScriptedProcess direct = new ScriptedProcess(true, () -> {
      throw failure;
    });
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, Duration.ofSeconds(60));
    launched.destroy();
    Throwable byTheForcedDestroy = catchThrowable(launched::destroyForcibly);

    Throwable byLaterClose = catchThrowable(launched::close);

    assertThat(byTheForcedDestroy)
        .isNull();
    assertThat(byLaterClose)
        .isNull();
    assertThat(delivered)
        .filteredOn(line -> line.startsWith("the TERM round"))
        .singleElement()
        .asString()
        .contains(failure.getMessage());
  }

  @Test
  void destroysListingFailureThatListingAfterTheCloseBeganClearedIsNotThrown() throws Exception {
    List<String> signalled = new CopyOnWriteArrayList<>();
    ProcessHandle payload = liveHandle("payload", signalled, 401);
    IllegalStateException failure = new IllegalStateException("the destroy's listings failed");
    AtomicBoolean closeBegan = new AtomicBoolean();
    ScriptedProcess direct = new ScriptedProcess(true, () -> {
      if (!closeBegan.get()) {
        throw failure;
      }
      return Stream.of(payload);
    });
    SandboxedProcess launched = launched(SandboxedLauncherKind.LINUX, direct, HOLDS_SEVERAL_LATE_POLLS);
    launched.destroy();
    awaitWalks(direct, 2);
    closeBegan.set(true);

    Throwable thrown = catchThrowable(launched::close);

    assertThat(signalled)
        .contains("destroy payload");
    assertThat(thrown)
        .isNull();
  }

  private static void awaitWalks(ScriptedProcess direct, int walks) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    while (direct.walks.get() < walks && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(5);
    }
    assertThat(direct.walks)
        .hasValueGreaterThanOrEqualTo(walks);
  }

  private static void awaitListings(SignalOrder order, int listings) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    while (order.events.stream()
        .filter("WALK list"::equals)
        .count() < listings && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(5);
    }
  }

  private static void awaitTerms(SignalOrder order, String term, int terms) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    while (order.events.stream()
        .filter(term::equals)
        .count() < terms && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(5);
    }
  }

  private static Stream<ProcessHandle> laterListingFails(int walk, RuntimeException failure) {
    if (walk >= 1) {
      throw failure;
    }
    return Stream.empty();
  }

  @Test
  void gracefulWaitInterruptedOnceItWaitsParksRatherThanSpinsAndKeepsTheStatus() throws Exception {
    Process direct = TestProcesses.start(List.of("/bin/sh", "-c", "trap '' TERM; echo ready; /bin/sleep 120 & wait"));
    afterTheRow.add(direct::destroyForcibly);
    assertThat(new BufferedReader(new InputStreamReader(direct.getInputStream(), StandardCharsets.US_ASCII))
        .readLine())
        .isEqualTo("ready");
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    Thread caller = Thread.currentThread();
    Thread interrupting = new Thread(() -> {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (caller.getState() != Thread.State.TIMED_WAITING && System.nanoTime() < deadline) {
        Thread.onSpinWait();
      }
      caller.interrupt();
    });
    interrupting.start();
    final Duration graceful = Duration.ofMillis(600);
    final long cpuBefore = threads.getCurrentThreadCpuTime();
    final long started = System.nanoTime();

    ProcessTree.stop(direct, graceful, new SignalGate());
    boolean kept = Thread.interrupted();
    interrupting.join();

    assertThat(kept)
        .isTrue();
    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isGreaterThanOrEqualTo(graceful);
    assertThat(Duration.ofNanos(threads.getCurrentThreadCpuTime() - cpuBefore))
        .isLessThan(graceful.dividedBy(3));
  }

  @Test
  void gracefulPassListsAgainUntilItFindsMoreThanTheNamespaceInitAndAsksThoseOnce() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ProcessHandle payload = liveHandle("payload", signalled);
    ProcessHandle helper = liveHandle("helper", signalled);
    ScriptedProcess direct = listing(List.of(), List.of(init), List.of(init, payload), List.of(init, payload, helper));

    CloseRound.close(sessions, direct, HOLDS_SEVERAL_LATE_POLLS, noStartTimesBut(init));

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy payload");
    assertThat(direct.walks)
        .hasValue(4);
  }

  @Test
  void gracefulPassThatFirstListsMoreThanTheNamespaceInitListsOnlyOnceMore() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ProcessHandle payload = liveHandle("payload", signalled);
    ProcessHandle helper = liveHandle("helper", signalled);
    ScriptedProcess direct = listing(List.of(init, payload), List.of(init, payload, helper));

    CloseRound.close(sessions, direct, Duration.ofMillis(200), noStartTimesBut(init));

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy init", "destroy payload");
    assertThat(direct.walks)
        .hasValue(2);
  }

  @Test
  void listingThatFailsOnceStillReachesThePayloadAtTheNextListing() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ProcessHandle payload = liveHandle("payload", signalled);
    ScriptedProcess direct = listing(List.of(init), new IllegalStateException("one listing failed"), List.of(init, payload));

    Throwable thrown = catchThrowable(() -> CloseRound.close(sessions, direct, HOLDS_SEVERAL_LATE_POLLS, noStartTimesBut(init)));

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy init", "destroy payload");
    assertThat(thrown)
        .isNull();
  }

  @Test
  void outerThatEndsAtTheListingThatReachesThePayloadLeavesThePayloadToTheNamespaceInitsPidfdKill() {
    List<String> signalled = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ProcessHandle payload = liveHandle("payload", signalled);
    IllegalStateException failure = new IllegalStateException("one listing failed");
    AtomicInteger listed = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(() -> listed.get() < 3, () -> switch (listed.getAndIncrement()) {
      case 0 -> Stream.of(init);
      case 1 -> throw failure;
      default -> Stream.of(init, payload);
    });
    AtomicBoolean outerEndedAtTheKill = new AtomicBoolean();

    Throwable thrown = catchThrowable(() -> CloseRound.close(sessions, direct, Duration.ofMillis(300), noStartTimesBut(init),
        new FakeInitPidfd(signalled, () -> PollOutcome.READABLE, () -> {
          outerEndedAtTheKill.set(listed.get() >= 3);
          return KillAnswer.SENT;
        }), delivered::add));

    assertThat(thrown)
        .isNull();
    assertThat(signalled)
        .contains("KILL init");
    assertThat(outerEndedAtTheKill)
        .isTrue();
    assertThat(signalled)
        .doesNotContain("destroy payload");
    assertThat(delivered)
        .filteredOn(line -> line.startsWith("the TERM round"))
        .singleElement()
        .asString()
        .contains("failed, and its end was confirmed", failure.getMessage());
  }

  @Test
  void listingThatFailsAndNoLaterListingReachingPastTheInitIsDeliveredAfterTheForcefulPass() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    IllegalStateException failure = new IllegalStateException("the listing failed");
    ScriptedProcess direct = listing(List.of(init), failure, List.of(init));

    Throwable thrown = catchThrowable(() -> CloseRound.close(sessions, direct, Duration.ofMillis(200), noStartTimesBut(init),
        new FakeInitPidfd(signalled, () -> PollOutcome.READABLE, () -> KillAnswer.SENT), delivered::add));

    assertThat(thrown)
        .isNull();
    assertThat(delivered)
        .filteredOn(line -> line.startsWith("the TERM round"))
        .singleElement()
        .asString()
        .contains(failure.getMessage());
    assertThat(direct.killed)
        .hasValue(1);
    assertThat(signalled)
        .contains("KILL init");
  }

  @Test
  void directProcessGoneDuringTheGracefulWaitIsNotListedAgainSinceItsPidCanBeReused() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ProcessHandle stranger = liveHandle("stranger", signalled);
    ScriptedProcess direct = new ScriptedProcess(() -> !signalled.contains("destroy init"), new Supplier<>() {
      private int listed;

      @Override
      public Stream<ProcessHandle> get() {
        return listed++ == 0 ? Stream.of(init) : Stream.of(init, stranger);
      }
    });

    CloseRound.close(sessions, direct, Duration.ofMillis(200), noStartTimesBut(init));

    assertThat(signalled)
        .doesNotContain("destroy stranger", "destroyForcibly stranger");
  }

  @Test
  void followUpWithoutThePidOrderAsksWhatStartedInAnEarlierTickAndSparesTheRest() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ProcessHandle payload = liveHandle("payload", signalled);
    ProcessHandle forkedBefore = liveHandle("forked-before", signalled);
    ProcessHandle trapHelper = liveHandle("trap-helper", signalled);
    ScriptedProcess direct = listing(List.of(init, payload), List.of(init, payload, forkedBefore, trapHelper));
    ProcessView ticks = new ProcessView() {
      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        if (handle == trapHelper) {
          return OptionalLong.of(100);
        }
        return handle == forkedBefore ? OptionalLong.of(99) : OptionalLong.of(98);
      }

      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.empty();
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }
    };

    CloseRound.close(sessions, direct, Duration.ofMillis(200), ticks);

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy init", "destroy payload", "destroy forked-before");
  }

  @Test
  void followUpAsksWhatWasForkedBeforeTheTermByPidOrderAndSparesWhatCameAfterOrWrapped() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled, 400);
    ProcessHandle payload = liveHandle("payload", signalled, 401);
    ProcessHandle sameTickChild = liveHandle("same-tick-child", signalled, 499);
    ProcessHandle trapHelper = liveHandle("trap-helper", signalled, 501);
    ProcessHandle wrapped = liveHandle("wrapped", signalled, 7);
    ScriptedProcess direct = listing(List.of(init, payload), List.of(init, payload, sameTickChild, trapHelper, wrapped));
    ProcessView view = new ProcessView() {
      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(handle == wrapped ? 101 : 100);
      }

      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.of(500);
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }
    };

    CloseRound.close(sessions, direct, Duration.ofMillis(200), view);

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy init", "destroy payload", "destroy same-tick-child");
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void lastPidIsReadOnlyOnceTheListingThatAsksHasEndedAndBeforeItsTerm(boolean firstListingHoldsThePayload) {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 400);
    ProcessHandle payload = liveHandle("payload", events, 401);
    AtomicInteger listed = new AtomicInteger();
    ScriptedProcess direct = new ScriptedProcess(true, () -> {
      int walk = listed.getAndIncrement();
      events.add("listed");
      return walk == 0 && !firstListingHoldsThePayload ? Stream.of(init) : Stream.of(init, payload);
    });

    CloseRound.close(sessions, direct, Duration.ofMillis(200), lastPidOf(events, 500, init));
    List<String> order = events.stream()
        .filter(event -> event.equals("listed") || event.equals("lastPid read") || event.equals("destroy payload"))
        .toList();

    assertThat(order.subList(0, order.indexOf("destroy payload")))
        .endsWith("listed", "lastPid read");
  }

  @Test
  void followUpListingThatFailsStillAsksTheChildForkedBeforeTheTermAtTheNextListing() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 400);
    ProcessHandle payload = liveHandle("payload", events, 401);
    ProcessHandle forkedBefore = liveHandle("forked-before-the-term", events, 499);
    ScriptedProcess direct = listing(List.of(init, payload), new IllegalStateException("the follow-up listing failed"),
        List.of(init, payload, forkedBefore));

    Throwable thrown = catchThrowable(() -> CloseRound.close(sessions, direct, Duration.ofMillis(300),
        lastPidOf(events, 500, init)));

    assertThat(events)
        .contains("destroy forked-before-the-term");
    assertThat(thrown)
        .isNull();
  }

  @Test
  void firstListingThatFailsIsNotThrownOnceLaterListingReachedPastTheInit() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 400);
    ProcessHandle payload = liveHandle("payload", events, 401);
    ScriptedProcess direct = listing(new IllegalStateException("the first listing failed"), List.of(init, payload));

    Throwable thrown = catchThrowable(() -> CloseRound.close(sessions, direct, Duration.ofMillis(200), lastPidOf(events, 500, init)));

    assertThat(events)
        .contains("destroy payload");
    assertThat(thrown)
        .isNull();
  }

  @Test
  void helperForkedAfterThePidWrappedInTheReadsOwnTickGetsNoTerm() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 4_194_290);
    ProcessHandle payload = liveHandle("payload", events, 4_194_291);
    ProcessHandle wrappedTrapHelper = liveHandle("wrapped-trap-helper", events, 301);
    ScriptedProcess direct = listing(List.of(init, payload), List.of(init, payload, wrappedTrapHelper));

    CloseRound.close(sessions, direct, Duration.ofMillis(200), wrappingView(4_194_303, 305, handle -> 100L, init));

    assertThat(events)
        .doesNotContain("destroy wrapped-trap-helper");
  }

  @Test
  void pidSpaceThatWrappedSinceTheReadLeavesEveryNewProcessToTheStartTickAlone() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 4_194_290);
    ProcessHandle payload = liveHandle("payload", events, 4_194_291);
    ProcessHandle inTheReadsTick = liveHandle("in-the-reads-tick", events, 4_194_302);
    ProcessHandle inAnEarlierTick = liveHandle("in-an-earlier-tick", events, 4_194_296);
    ScriptedProcess direct = listing(List.of(init, payload), List.of(init, payload, inTheReadsTick, inAnEarlierTick));

    CloseRound.close(sessions, direct, Duration.ofMillis(200),
        wrappingView(4_194_303, 305, handle -> handle == inAnEarlierTick ? 99L : 100L, init));

    assertThat(events)
        .filteredOn(event -> event.startsWith("destroy in-"))
        .containsExactly("destroy in-an-earlier-tick");
  }

  @Test
  void listingAgainComesTenMillisecondsAfterTheFirstListingThenBacksOffToItsLongestInterval() {
    ProcessHandle init = liveHandle("init", new CopyOnWriteArrayList<>());
    AtomicLong clock = new AtomicLong();
    List<Long> walkedAtMillis = new ArrayList<>();
    ScriptedProcess direct = new ScriptedProcess(true, () -> {
      walkedAtMillis.add(TimeUnit.NANOSECONDS.toMillis(clock.get()));
      return Stream.of(init);
    });
    BeyondTheInit round = new BeyondTheInit(direct, new ArrayList<>(), handle -> handle == init, NO_START_TIMES, clock::get);

    ProcessTree.askTheFirstListing(round);
    passEveryMillisecond(round, clock, 2000);

    assertThat(walkedAtMillis)
        .containsExactly(0L, 10L, 30L, 70L, 150L, 310L, 470L, 630L, 790L, 950L, 1110L, 1270L, 1430L, 1590L, 1750L, 1910L);
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void followUpListsTwentyMillisecondsAfterTheTermHoweverLongTheListingThatAskedTook(boolean firstListingHoldsThePayload) {
    int askingWalk = firstListingHoldsThePayload ? 0 : 1;
    AtomicLong clock = new AtomicLong();
    AtomicLong termAt = new AtomicLong();
    ProcessHandle init = liveHandle("init", new CopyOnWriteArrayList<>());
    ProcessHandle payload = termTimedHandle(() -> termAt.compareAndSet(0, clock.get()));
    List<Long> walkedAt = new ArrayList<>();
    ScriptedProcess direct = new ScriptedProcess(true, () -> {
      walkedAt.add(clock.get());
      if (walkedAt.size() - 1 == askingWalk) {
        clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(40));
      }
      return walkedAt.size() - 1 < askingWalk ? Stream.of(init) : Stream.of(init, payload);
    });
    BeyondTheInit round = new BeyondTheInit(direct, new ArrayList<>(), handle -> handle == init, NO_START_TIMES, clock::get);

    ProcessTree.askTheFirstListing(round);
    passEveryMillisecond(round, clock, 200);

    assertThat(TimeUnit.NANOSECONDS.toMillis(walkedAt.get(askingWalk + 1) - termAt.get()))
        .isEqualTo(20);
  }

  @Test
  void childWhosePidIsTheReadValueIsAskedInTheFollowUp() {
    List<String> events = new CopyOnWriteArrayList<>();
    ProcessHandle init = liveHandle("init", events, 400);
    ProcessHandle payload = liveHandle("payload", events, 401);
    ProcessHandle lastForked = liveHandle("last-forked-before-the-read", events, 500);
    ScriptedProcess direct = listing(List.of(init, payload), List.of(init, payload, lastForked));

    CloseRound.close(sessions, direct, Duration.ofMillis(200), lastPidOf(events, 500, init));

    assertThat(events)
        .contains("destroy last-forked-before-the-read");
  }

  @Test
  void listingAgainWhileTheInitHasNoChildReadsOnlyItsChildrenAndNeverTheWholeTree() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ScriptedProcess direct = listing(List.of(init));
    AtomicInteger childReads = new AtomicInteger();

    CloseRound.close(sessions, direct, HOLDS_SEVERAL_LATE_POLLS, childrenOfInit(init, () -> {
      childReads.incrementAndGet();
      return List.of();
    }));

    assertThat(direct.walks)
        .hasValue(1);
    assertThat(childReads.get())
        .isGreaterThanOrEqualTo(5);
  }

  @Test
  void wholeTreeIsListedOnceTheInitShowsChildAndWhatItFindsIsAsked() {
    List<String> signalled = new ArrayList<>();
    ProcessHandle init = liveHandle("init", signalled);
    ProcessHandle payload = liveHandle("payload", signalled);
    ScriptedProcess direct = listing(List.of(init), List.of(init, payload));
    AtomicInteger childReads = new AtomicInteger();

    CloseRound.close(sessions, direct, HOLDS_SEVERAL_LATE_POLLS, childrenOfInit(init,
        () -> childReads.incrementAndGet() < 3 ? List.of() : List.of(42L)));

    assertThat(signalled)
        .filteredOn(signal -> signal.startsWith("destroy "))
        .containsExactly("destroy init", "destroy payload");
  }

  private static ProcessView noStartTimesBut(ProcessHandle init) {
    return new ProcessView() {
      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public long now() {
        return 0;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.empty();
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.empty();
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }
    };
  }

  private static ProcessView childrenOfInit(ProcessHandle init, Supplier<List<Long>> children) {
    return new ProcessView() {
      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public long now() {
        return 0;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.empty();
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.empty();
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return handle == init ? Optional.of(children.get()) : Optional.empty();
      }
    };
  }

  private static ProcessView lastPidOf(List<String> events, long lastPid, ProcessHandle init) {
    return new ProcessView() {
      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(100);
      }

      @Override
      public OptionalLong lastPid() {
        events.add("lastPid read");
        return OptionalLong.of(lastPid);
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }
    };
  }

  private static ProcessView wrappingView(long readBeforeTheTerm, long readAfterTheWrap, Function<ProcessHandle, Long> starts,
      ProcessHandle init) {
    AtomicInteger reads = new AtomicInteger();
    return new ProcessView() {
      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(starts.apply(handle));
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.of(reads.getAndIncrement() == 0 ? readBeforeTheTerm : readAfterTheWrap);
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }
    };
  }

  private static ProcessView lastPidAfterTheWalks(AtomicInteger walks, int walksBeforeTheChange, long before, long after,
      ProcessHandle init) {
    return new ProcessView() {
      @Override
      public boolean isNamespaceInit(ProcessHandle handle) {
        return handle == init;
      }

      @Override
      public long now() {
        return 100;
      }

      @Override
      public OptionalLong startOf(ProcessHandle handle) {
        return OptionalLong.of(100);
      }

      @Override
      public OptionalLong lastPid() {
        return OptionalLong.of(walks.get() >= walksBeforeTheChange ? after : before);
      }

      @Override
      public Optional<List<Long>> childrenOf(ProcessHandle handle) {
        return Optional.empty();
      }
    };
  }

  private static void awaitAtMost(CountDownLatch latch, Duration limit) {
    try {
      latch.await(limit.toNanos(), TimeUnit.NANOSECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitThroughInterrupts(CountDownLatch latch) {
    boolean interrupted = false;
    while (true) {
      try {
        latch.await();
        break;
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static ProcessHandle termTimedHandle(Runnable onTerm) {
    return (ProcessHandle) Proxy.newProxyInstance(ProcessHandle.class.getClassLoader(), new Class<?>[] {ProcessHandle.class},
        (proxy, method, arguments) -> switch (method.getName()) {
          case "destroy" -> {
            onTerm.run();
            yield true;
          }
          case "destroyForcibly", "isAlive" -> true;
          case "pid" -> 0L;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == arguments[0];
          case "toString" -> "payload";
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }

  private static void passEveryMillisecond(BeyondTheInit round, AtomicLong clock, long untilMillis) {
    long until = TimeUnit.MILLISECONDS.toNanos(untilMillis);
    while (clock.get() < until) {
      clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(1));
      round.askOnceListed();
    }
  }

  private static ScriptedProcess listing(Object... listings) {
    AtomicInteger listed = new AtomicInteger();
    return new ScriptedProcess(true, () -> {
      Object listing = listings[Math.min(listed.getAndIncrement(), listings.length - 1)];
      if (listing instanceof RuntimeException failure) {
        throw failure;
      }
      List<?> handles = (List<?>) listing;
      return handles.stream()
          .map(ProcessHandle.class::cast);
    });
  }

  private static ProcessHandle liveHandle(String name, List<String> signalled) {
    return liveHandle(name, signalled, 0);
  }

  private static ProcessHandle liveHandle(String name, List<String> signalled, long pid) {
    return (ProcessHandle) Proxy.newProxyInstance(ProcessHandle.class.getClassLoader(), new Class<?>[] {ProcessHandle.class},
        (proxy, method, arguments) -> switch (method.getName()) {
          case "destroy", "destroyForcibly" -> {
            signalled.add(method.getName() + " " + name);
            yield true;
          }
          case "isAlive" -> true;
          case "pid" -> pid;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == arguments[0];
          case "toString" -> name;
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }

  private static Stream<ProcessHandle> failingWalk() {
    throw WALK_FAILURE;
  }

  private static ProcessHandle handle(String name, List<String> reached, RuntimeException failure) {
    return (ProcessHandle) Proxy.newProxyInstance(ProcessHandle.class.getClassLoader(), new Class<?>[] {ProcessHandle.class},
        (proxy, method, arguments) -> switch (method.getName()) {
          case "destroy", "destroyForcibly" -> {
            reached.add(method.getName() + " " + name);
            if (failure != null) {
              throw failure;
            }
            yield true;
          }
          case "isAlive" -> false;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == arguments[0];
          case "toString" -> name;
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }

  private SandboxedProcess launched(SandboxedLauncherKind launcher, Process direct, Duration graceful) throws IOException {
    if (launcher == SandboxedLauncherKind.MAC) {
      SandboxTimeouts timeouts = SandboxTimeouts.defaults()
          .withGracefulShutdown(graceful);
      Path root = scratch.toRealPath();
      afterTheRow.add(direct::destroyForcibly);
      SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
          "test", message -> {});
      Path profile = Files.createFile(root.resolve("profile-" + System.nanoTime() + ".sb"));
      return TestSessions.open(direct,
          TestReservations.unbudgeted(proxy), profile, Optional.empty(),
          SessionOutbox.handedOver(delivered::add, timeouts), timeouts,
          TestHostTools.netstatQueries(timeouts));
    }
    boolean scripted = direct instanceof ScriptedProcess || direct instanceof OrderedProcess;
    return launchedOnLinux(direct, graceful, delivered::add, () -> {}, ProcFsView.onThisHost(), scripted ? NoNamespace.end()
        : endingTheTreeOf(direct));
  }

  private static SessionEnd endingTheTreeOf(Process direct) {
    return NoNamespace.endOf(new FakeInitPidfd(new CopyOnWriteArrayList<>(), () -> PollOutcome.READABLE, () -> {
      direct.descendants()
          .forEach(ProcessHandle::destroyForcibly);
      return KillAnswer.SENT;
    }));
  }

  private SandboxedProcess launchedOnLinux(Process direct, Duration graceful, Consumer<String> diagnostics, Runnable unload,
      ProcessView view) throws IOException {
    return launchedOnLinux(direct, graceful, diagnostics, unload, view, NoNamespace.end());
  }

  private SandboxedProcess launchedOnLinux(Process direct, Duration graceful, Consumer<String> diagnostics, Runnable unload,
      ProcessView view, SessionEnd end) throws IOException {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(graceful);
    Path root = scratch.toRealPath();
    afterTheRow.add(direct::destroyForcibly);
    Supplier<Process> started = () -> direct;
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch-" + System.nanoTime() + ".log")
            .toFile())
        .timeouts(timeouts)
        .build();
    return TestHostTools.trustedLauncher(diagnostics,
        StubBwrapLaunchHost.capturingThrough(sessions, unload, started, view, end))
        .launch(request);
  }

  private static Thread daemon(ThrowingCallable call) {
    return Thread.ofPlatform()
        .daemon()
        .start(() -> catchThrowable(call));
  }

  private static List<String> stackOfCallStillRunning(ThrowingCallable call) throws InterruptedException {
    Thread calling = daemon(call);
    if (calling.join(Duration.ofSeconds(3))) {
      return List.of();
    }
    return Stream.of(calling.getStackTrace())
        .map(StackTraceElement::toString)
        .toList();
  }

  private long firstLinePid(Process process) throws IOException {
    long pid = Long.parseLong(new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII))
        .readLine());
    afterTheRow.add(() -> ProcessHandle.of(pid)
        .ifPresent(ProcessHandle::destroyForcibly));
    return pid;
  }

  private static boolean goneWithin(long pid, Duration limit) throws InterruptedException {
    long deadline = System.nanoTime() + limit.toNanos();
    while (ProcessHandle.of(pid)
        .filter(ProcessHandle::isAlive)
        .isPresent() && System.nanoTime() < deadline) {
      TimeUnit.MILLISECONDS.sleep(20);
    }
    return ProcessHandle.of(pid)
        .filter(ProcessHandle::isAlive)
        .isEmpty();
  }
}
