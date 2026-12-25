package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

class BwrapSandboxedProcessVerdictTest {

  private static final Duration GRACEFUL = Duration.ofMillis(100);

  private Path sessions;
  private final List<String> delivered = new CopyOnWriteArrayList<>();
  private final List<String> pidfdEvents = new CopyOnWriteArrayList<>();
  private final List<Runnable> afterTheRow = new CopyOnWriteArrayList<>();
  private final AtomicReference<CloseDiagnostics> buffer = new AtomicReference<>();

  @BeforeEach
  void openTheSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-verdict-");
  }

  @AfterEach
  void removeTheSessionsDirectory() throws IOException {
    afterTheRow.forEach(Runnable::run);
    try (Stream<Path> walked = Files.walk(sessions)) {
      for (Path entry : walked.sorted(java.util.Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  @Test
  void twoConcurrentClosesOfAnEndNeverReadBothThrow() throws Exception {
    BwrapSandboxedProcess process = rig()
        .pidfd(never())
        .build();
    AtomicReference<Throwable> other = new AtomicReference<>();

    Thread second = Thread.ofPlatform()
        .start(() -> other.set(catchThrowable(process::close)));
    Throwable first = catchThrowable(process::close);
    second.join();

    assertThat(List.of(first, other.get()))
        .allSatisfy(thrown -> assertThat(thrown)
            .isInstanceOf(SandboxEndUnconfirmedException.class));
  }

  @Test
  void closeThrowsWhileTheEndIsUnreadAndReturnsOnceItIsRead() {
    AtomicReference<PollOutcome> polled = new AtomicReference<>(PollOutcome.CLEAN);
    BwrapSandboxedProcess process = rig()
        .pidfd(polled::get)
        .build();

    Throwable first = catchThrowable(process::close);
    Throwable second = catchThrowable(process::close);
    polled.set(PollOutcome.READABLE);
    Throwable third = catchThrowable(process::close);

    assertThat(first)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(second)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(third)
        .isNull();
  }

  @Test
  void laterCloseKillsTheInitAgainAndThrowsAgainUntilItHasEnded() {
    AtomicReference<PollOutcome> polled = new AtomicReference<>(PollOutcome.CLEAN);
    FakeInitPidfd init = new FakeInitPidfd(pidfdEvents, polled::get, () -> KillAnswer.SENT);
    BwrapSandboxedProcess process = rig()
        .pidfd(init)
        .build();

    Throwable first = catchThrowable(process::close);
    int killsOfTheFirst = init.kills.get();
    Throwable second = catchThrowable(process::close);
    final int killsOfBoth = init.kills.get();
    polled.set(PollOutcome.READABLE);
    Throwable third = catchThrowable(process::close);

    assertThat(List.of(first, second))
        .allSatisfy(thrown -> assertUnconfirmed(thrown, SandboxEndUnconfirmedReason.INIT_NOT_ENDED));
    assertThat(killsOfTheFirst)
        .isPositive();
    assertThat(killsOfBoth)
        .isGreaterThan(killsOfTheFirst);
    assertThat(third)
        .isNull();
  }

  @Test
  void laterCloseKillsTheOuterAgainAndThrowsAgainUntilItHasEnded() {
    AtomicBoolean ended = new AtomicBoolean();
    UnendingExit outer = new UnendingExit(ended::get);
    BwrapSandboxedProcess process = rig()
        .outer(LingeringProcess.endingAt(Long.MAX_VALUE), outer)
        .build();

    Throwable first = catchThrowable(process::close);
    int killsOfTheFirst = outer.kills.get();
    Throwable second = catchThrowable(process::close);
    final int killsOfBoth = outer.kills.get();
    ended.set(true);
    Throwable third = catchThrowable(process::close);

    assertThat(List.of(first, second))
        .allSatisfy(thrown -> assertUnconfirmed(thrown, SandboxEndUnconfirmedReason.OUTER_NOT_ENDED));
    assertThat(killsOfTheFirst)
        .isPositive();
    assertThat(killsOfBoth)
        .isGreaterThan(killsOfTheFirst);
    assertThat(third)
        .isNull();
  }

  @Test
  void carriersSeenBeforeTheEndWasConfirmedAreScannedAgainAndAnEmptyScanReturns() {
    AtomicBoolean scanned = new AtomicBoolean();
    BwrapSandboxedProcess process = rig()
        .pidfd(() -> scanned.get() ? PollOutcome.READABLE : PollOutcome.CLEAN)
        .scan(scanning(scanned, carrying(), SandboxEndScanOutcome.empty()))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isNull();
  }

  @Test
  void carriersSeenBeforeTheEndWasConfirmedAndAnUnreadableRescanReturnWithTheLine() {
    AtomicBoolean scanned = new AtomicBoolean();
    BwrapSandboxedProcess process = rig()
        .pidfd(() -> scanned.get() ? PollOutcome.READABLE : PollOutcome.CLEAN)
        .scan(scanning(scanned, carrying(), SandboxEndScanOutcome.unreadable("proc refused")))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isNull();
    assertThat(delivered)
        .anyMatch(line -> line.contains("the re-scan after the end could not read /proc"));
  }

  @Test
  void carriersSeenAfterTheConfirmationThrowUntilAnEmptyScanAndAnUnreadableOneKeepsThrowing() {
    BwrapSandboxedProcess process = rig()
        .scan(answering(carrying(), SandboxEndScanOutcome.unreadable("proc refused"),
            SandboxEndScanOutcome.empty()))
        .build();

    Throwable first = catchThrowable(process::close);
    Throwable second = catchThrowable(process::close);
    Throwable third = catchThrowable(process::close);

    assertThat(List.of(first, second))
        .allSatisfy(thrown -> assertThat(thrown)
            .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.reason())
                .isEqualTo(SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT)));
    assertThat(third)
        .isNull();
  }

  @Test
  void twoLaterClosesRacingOnTheRescanScanOnceAndBothReturn() throws Exception {
    AtomicInteger scans = new AtomicInteger();
    CountDownLatch inTheRescan = new CountDownLatch(1);
    BwrapSandboxedProcess process = rig()
        .scan(sessionId -> {
          if (scans.incrementAndGet() == 1) {
            return carrying();
          }
          inTheRescan.countDown();
          SandboxedPayloadRows.pause(Duration.ofMillis(200));
          return SandboxEndScanOutcome.empty();
        })
        .build();
    catchThrowable(process::close);
    AtomicReference<Throwable> other = new AtomicReference<>();

    Thread second = Thread.ofPlatform()
        .start(() -> other.set(catchThrowable(process::close)));
    Throwable first = catchThrowable(process::close);
    second.join();

    assertThat(scans.get())
        .isEqualTo(2);
    assertThat(first)
        .isNull();
    assertThat(other.get())
        .isNull();
  }

  @Test
  void scanThatThrowsKeepsTheSessionWithTheKeptLineForEveryCloserAndTheOutcomeCarriesTheThrowable() throws Exception {
    IllegalStateException failure = new IllegalStateException("the scan failed");
    CountDownLatch scanning = new CountDownLatch(1);
    BwrapSandboxedProcess process = rig()
        .scan(sessionId -> {
          scanning.countDown();
          SandboxedPayloadRows.pause(Duration.ofMillis(200));
          throw failure;
        })
        .build();
    AtomicReference<Throwable> first = new AtomicReference<>();

    Thread releasing = Thread.ofPlatform()
        .start(() -> first.set(catchThrowable(process::close)));
    assertThat(scanning.await(5, TimeUnit.SECONDS))
        .isTrue();
    Throwable second = catchThrowable(process::close);
    releasing.join();

    assertThat(second)
        .isNull();
    assertThat(first.get())
        .isNull();
    assertThat(delivered)
        .anyMatch(line -> line.startsWith("kept sandbox session") && line.contains("the scan threw " + failure));
  }

  @Test
  void scanThatThrowsRecordsAnUnreadableOutcomeWhoseCauseIsTheThrowable() {
    IllegalStateException failure = new IllegalStateException("the scan failed");
    List<SandboxEndScanOutcome> outcomes = new CopyOnWriteArrayList<>();
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    BwrapSession session = BwrapSessionStore.openAt(root, lock -> new BwrapSession(root, lock, SandboxTimeouts.defaults(),
        BwrapSessions.REMOVED, sessionId -> {
          throw failure;
        }, CloseDiagnostics.over(delivered::add)));

    Optional<String> kept = session.release(outcomes::add);

    assertThat(kept)
        .contains("the scan threw " + failure);
    assertThat(outcomes)
        .singleElement()
        .satisfies(outcome -> assertThat(outcome.cause())
            .containsSame(failure));
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void releaseWorkNeverCallsTheConsumersProcess() throws Exception {
    Process started = TestProcesses.start(List.of("/bin/sleep", "30"));
    ConsumersBackend backend = new ConsumersBackend(started);
    BwrapSandboxedProcess process = rig()
        .outer(new TerminalBackendProcess(backend), BackendExit.of(started))
        .build();
    backend.blockFromNowOn();

    try {
      AtomicReference<Throwable> destroyed = new AtomicReference<>();
      AtomicReference<Throwable> closed = new AtomicReference<>();
      assertThat(Thread.ofPlatform()
          .daemon()
          .start(() -> destroyed.set(catchThrowable(process::destroyForcibly)))
          .join(Duration.ofSeconds(20)))
          .isTrue();
      assertThat(Thread.ofPlatform()
          .daemon()
          .start(() -> closed.set(catchThrowable(process::close)))
          .join(Duration.ofSeconds(20)))
          .isTrue();

      assertThat(backend.calls())
          .isEmpty();
      assertThat(closed.get())
          .isNull();
    } finally {
      backend.unblock();
      started.destroyForcibly();
    }
  }

  @Test
  void closeCalledFromInsideItsOwnReleaseWorkIsRefusedAndTheOuterCloseStillEndsTheSession() {
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    List<Throwable> inner = new CopyOnWriteArrayList<>();
    BwrapSandboxedProcess process = rig()
        .scan(sessionId -> {
          inner.add(catchThrowable(() -> self.get()
              .close()));
          return SandboxEndScanOutcome.empty();
        })
        .build();
    self.set(process);

    Throwable outer = catchThrowable(process::close);

    assertThat(inner)
        .singleElement()
        .isInstanceOfSatisfying(IllegalStateException.class, refused -> assertThat(refused)
            .hasMessageStartingWith("warden cannot close sandboxed process pid=" + process.pid() + " from inside its own close"));
    assertThat(outer)
        .isNull();
  }

  @Test
  void scanThatThrowsAnErrorRethrowsItOnceTheLockIsClosed() {
    StubError failure = new StubError();
    BwrapSandboxedProcess process = rig()
        .scan(sessionId -> {
          throw failure;
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(failure);
  }

  @Test
  void scanThatThrowsLeavesAnUnreadableOutcomeOnTheUnconfirmedEnd() {
    IllegalStateException failure = new IllegalStateException("the scan failed");
    BwrapSandboxedProcess process = rig()
        .pidfd(never())
        .scan(sessionId -> {
          throw failure;
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.scan()
            .kind())
            .isEqualTo(SandboxEndScanKind.UNREADABLE));
  }

  @Test
  void confirmedEndWithAnUnreadableScanReturnsWithTheKeptLine() {
    BwrapSandboxedProcess process = rig()
        .scan(sessionId -> SandboxEndScanOutcome.unreadable("proc refused"))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isNull();
    assertThat(delivered)
        .anyMatch(line -> line.startsWith("kept sandbox session") && line.contains("proc refused"));
  }

  @Test
  void confirmedEndWhoseUnloadFailsThrowsTheSessionFilesCarryingThatFailureAndNoUnconfirmedEnd() {
    IllegalStateException unloadFailure = new IllegalStateException("the unload failed");
    BwrapSandboxedProcess process = rig()
        .unload(() -> {
          throw unloadFailure;
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
            .containsExactly(SandboxResource.SESSION_FILES));
    assertThat(thrown.getSuppressed())
        .containsExactly(unloadFailure);
  }

  @Test
  void readableInitWithAnOuterThatNeverEndsIsTheOuterNotEnded() {
    BwrapSandboxedProcess process = rig()
        .outer(LingeringProcess.endingAt(Long.MAX_VALUE))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class,
            unconfirmed -> assertThat(unconfirmed.reason())
                .isEqualTo(SandboxEndUnconfirmedReason.OUTER_NOT_ENDED));
  }

  @Test
  void onlyOneRoundLineIsDeliveredWhenTwoClosersReachTheConfirmedVerdictTogether() throws Exception {
    AtomicBoolean heldOnce = new AtomicBoolean();
    FakeInitPidfd pidfd = new FakeInitPidfd(pidfdEvents, () -> PollOutcome.READABLE, () -> KillAnswer.SENT);
    BwrapSandboxedProcess process = rig()
        .pidfd(pidfd)
        .outer(new ScriptedProcess(true, () -> {
          throw new IllegalStateException("every listing fails");
        }))
        .entering(line -> {
          if (line.startsWith("the TERM round") && heldOnce.compareAndSet(false, true)) {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (pidfd.closes.size() < 2 && System.nanoTime() - deadline < 0) {
              Thread.onSpinWait();
            }
            SandboxedPayloadRows.pause(Duration.ofMillis(50));
          }
        })
        .build();

    Thread second = Thread.ofPlatform()
        .start(() -> catchThrowable(process::close));
    catchThrowable(process::close);
    second.join();

    assertThat(delivered)
        .filteredOn(line -> line.startsWith("the TERM round"))
        .hasSize(1);
  }

  @Test
  void errorInTheRoundIsThrownWhenTheEndIsConfirmed() {
    OutOfMemoryError error = new OutOfMemoryError("the round failed");
    BwrapSandboxedProcess process = rig()
        .outer(new ScriptedProcess(true, () -> {
          throw error;
        }))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(error);
  }

  @Test
  void errorOfTheFirstListingAloneIsThrownWhenTheEndIsConfirmed() {
    OutOfMemoryError error = new OutOfMemoryError("the first listing failed");
    AtomicInteger listings = new AtomicInteger();
    BwrapSandboxedProcess process = rig()
        .outer(new ScriptedProcess(true, () -> {
          if (listings.getAndIncrement() == 0) {
            throw error;
          }
          return Stream.of();
        }))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(error);
  }

  @Test
  void listingFailureWithAnEndNeverReadIsSuppressedOntoTheUnconfirmedEnd() {
    IllegalStateException listing = new IllegalStateException("the listing failed");
    BwrapSandboxedProcess process = rig()
        .pidfd(never())
        .outer(new ScriptedProcess(true, () -> {
          throw listing;
        }))
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(thrown.getSuppressed())
        .contains(listing);
  }

  @Test
  void listingFailureWaitsTheGracefulTime() {
    BwrapSandboxedProcess process = rig()
        .outer(new ScriptedProcess(true, () -> {
          throw new IllegalStateException("Too many open files");
        }))
        .graceful(Duration.ofMillis(300))
        .build();
    long begun = System.nanoTime();

    catchThrowable(process::close);

    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isGreaterThanOrEqualTo(Duration.ofMillis(300));
  }

  @Test
  void forcedDestroyAfterDestroyWhoseListingFailedReturns() throws Exception {
    BwrapSandboxedProcess process = rig()
        .outer(new ScriptedProcess(true, () -> {
          throw new IllegalStateException("the listing failed");
        }))
        .graceful(Duration.ofSeconds(60))
        .build();
    process.destroy();
    SandboxedPayloadRows.pause(Duration.ofMillis(200));

    Throwable thrown = catchThrowable(process::destroyForcibly);

    assertThat(thrown)
        .isNull();
  }

  @Test
  void consumerOfTheProxysStopLineSeesTheVerdictAlreadyDecided() {
    List<String> seen = new CopyOnWriteArrayList<>();
    FakeInitPidfd pidfd = new FakeInitPidfd(pidfdEvents, () -> PollOutcome.READABLE, () -> KillAnswer.SENT);
    BwrapSandboxedProcess process = rig()
        .pidfd(pidfd)
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            seen.add("pidfd closes " + pidfd.closes);
          }
        })
        .build();

    process.close();

    assertThat(seen)
        .containsExactly("pidfd closes [CONFIRMED]");
  }

  @Test
  void consumerOfTheRelaysStopLineSeesTheVerdictAlreadyDecided() throws Exception {
    List<String> seen = new CopyOnWriteArrayList<>();
    FakeInitPidfd pidfd = new FakeInitPidfd(pidfdEvents, () -> PollOutcome.READABLE, () -> KillAnswer.SENT);
    BwrapSandboxedProcess process = rig()
        .pidfd(pidfd)
        .relay(true)
        .consumer(line -> {
          if (line.startsWith("control-plane relay stopped")) {
            seen.add("pidfd closes " + pidfd.closes);
          }
        })
        .build();

    process.close();

    assertThat(seen)
        .containsExactly("pidfd closes [CONFIRMED]");
  }

  @Test
  void consumerThatClosesFromTheStopLineGetsTheVerdictTheOuterCloseThrows() {
    AtomicReference<Throwable> inner = new AtomicReference<>();
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .pidfd(never())
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            inner.set(catchThrowable(() -> self.get()
                .close()));
            LaunchCleanup.throwIfPresent(inner.get());
          }
        })
        .build();
    self.set(process);

    Throwable outer = catchThrowable(process::close);

    assertThat(inner.get())
        .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class,
            unconfirmed -> assertThat(unconfirmed.reason())
                .isEqualTo(SandboxEndUnconfirmedReason.INIT_NOT_ENDED));
    assertThat(outer)
        .isSameAs(inner.get());
  }

  @Test
  void consumerFailureOnTheStopLineOfConfirmedEndIsThrownAfterTheRelease() {
    IllegalStateException refusal = new IllegalStateException("the consumer refused");
    AtomicInteger unloads = new AtomicInteger();
    BwrapSandboxedProcess process = rig()
        .unload(unloads::incrementAndGet)
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            throw refusal;
          }
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(refusal);
    assertThat(unloads.get())
        .isOne();
  }

  @Test
  void lineOfAnotherThreadDuringTheCloseIsDeliveredAfterTheVerdictOnTheClosingThread() throws Exception {
    List<String> deliveredOn = new CopyOnWriteArrayList<>();
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    FakeInitPidfd pidfd = new FakeInitPidfd(pidfdEvents, () -> PollOutcome.READABLE, () -> KillAnswer.SENT);
    BwrapSandboxedProcess process = rig()
        .pidfd(pidfd)
        .unload(() -> {
          Thread producer = Thread.ofPlatform()
              .name("producer")
              .start(() -> buffer.get()
                  .unattended("from another thread"));
          joinQuietly(producer);
        })
        .consumer(line -> deliveredOn.add(Thread.currentThread()
            .getName() + " closes=" + pidfd.closes + ": " + line))
        .build();
    self.set(process);

    Thread closing = Thread.ofPlatform()
        .name("closing")
        .start(process::close);
    closing.join();

    assertThat(deliveredOn)
        .contains("closing closes=[CONFIRMED]: from another thread");
  }

  @Test
  void consumerThatJoinsCloseOnAnotherThreadFromItsLineDoesNotDeadlock() {
    AtomicReference<Boolean> joined = new AtomicReference<>();
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            try {
              joined.set(Thread.ofPlatform()
                  .start(() -> catchThrowable(() -> self.get()
                      .close()))
                  .join(Duration.ofSeconds(3)));
            } catch (InterruptedException interrupted) {
              Thread.currentThread()
                  .interrupt();
            }
          }
        })
        .build();
    self.set(process);

    process.close();

    assertThat(joined.get())
        .isTrue();
  }

  @Test
  void consumerErrorOnConfirmedEndIsThrown() {
    NoClassDefFoundError error = new NoClassDefFoundError("consumer class");
    BwrapSandboxedProcess process = rig()
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            throw error;
          }
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(error);
  }

  @Test
  void interruptedCloseDeliversWithTheInterruptClearedAndSetsItAgain() {
    List<Boolean> interruptedOnTheLine = new CopyOnWriteArrayList<>();
    BwrapSandboxedProcess process = rig()
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            interruptedOnTheLine.add(Thread.currentThread()
                .isInterrupted());
          }
        })
        .build();

    Thread.currentThread()
        .interrupt();
    process.close();
    boolean kept = Thread.interrupted();

    assertThat(interruptedOnTheLine)
        .containsExactly(false);
    assertThat(kept)
        .isTrue();
  }

  @Test
  void consumerErrorOnAnEndNeverReadIsSuppressedOntoTheUnconfirmedEnd() {
    NoClassDefFoundError error = new NoClassDefFoundError("consumer class");
    BwrapSandboxedProcess process = rig()
        .pidfd(never())
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            throw error;
          }
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(thrown.getSuppressed())
        .contains(error);
  }

  @Test
  void wardenErrorInTheReleaseIsThrownWithTheConsumersFailureSuppressed() {
    OutOfMemoryError error = new OutOfMemoryError("the unload failed");
    IllegalStateException refusal = new IllegalStateException("the consumer refused");
    BwrapSandboxedProcess process = rig()
        .unload(() -> {
          throw error;
        })
        .consumer(line -> {
          if (line.startsWith("proxy stopped")) {
            throw refusal;
          }
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(error);
    assertThat(thrown.getSuppressed())
        .contains(refusal);
  }

  @Test
  void wardenErrorWithAnEndNeverReadCarriesTheUnconfirmedEndWhichDoesNotCarryTheErrorBack() {
    OutOfMemoryError error = new OutOfMemoryError("the unload failed");
    BwrapSandboxedProcess process = rig()
        .pidfd(never())
        .unload(() -> {
          throw error;
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(error);
    assertThat(thrown.getSuppressed())
        .singleElement()
        .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.getSuppressed())
            .doesNotContain(error));
  }

  @Test
  void wardenErrorWithStopFailureOnConfirmedEndCarriesTheSessionFilesAndReportsTheStopFailure() {
    OutOfMemoryError error = new OutOfMemoryError("the unload failed");
    IllegalStateException stopFailure = new IllegalStateException("the forced destroy failed");
    BwrapSandboxedProcess process = rig()
        .outer(new ForcedDestroyRefusedOnce(new ForcedStubProcess(Optional.empty(), true), stopFailure))
        .unload(() -> {
          throw error;
        })
        .build();

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(error);
    assertThat(thrown.getSuppressed())
        .singleElement()
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> {
          assertThat(incomplete.resources())
              .containsExactly(SandboxResource.SESSION_FILES);
          assertThat(incomplete.getSuppressed())
              .isEmpty();
        });
    assertThat(stopFailure.getSuppressed())
        .isEmpty();
    assertThat(delivered)
        .contains("the stop of sandboxed process pid=0 failed, and its end was confirmed: " + stopFailure);
  }

  @Test
  void sharedLineWhoseConsumerThrowsGoesToTheFailureThreadAndTheConfirmedCloseReturns() throws Exception {
    IllegalStateException refusal = new IllegalStateException("the consumer refused the shared line");
    List<Throwable> callersHandler = new CopyOnWriteArrayList<>();
    AtomicReference<Throwable> failureThreads = new AtomicReference<>();
    CountDownLatch handed = new CountDownLatch(1);
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .unload(() -> joinQuietly(Thread.ofPlatform()
            .start(() -> buffer.get()
                .unattended("shared"))))
        .consumer(line -> {
          if (line.equals("shared")) {
            throw refusal;
          }
        })
        .failureThreads(failures -> {
          Thread thread = CloseDiagnosticsSeams.SYSTEM.failureThreads()
              .apply(failures);
          thread.setUncaughtExceptionHandler((ignored, thrown) -> {
            failureThreads.set(thrown);
            handed.countDown();
          });
          return thread;
        })
        .build();
    self.set(process);
    Thread.UncaughtExceptionHandler before = Thread.currentThread()
        .getUncaughtExceptionHandler();
    Thread.currentThread()
        .setUncaughtExceptionHandler((thread, thrown) -> callersHandler.add(thrown));
    Throwable thrown;
    try {
      thrown = catchThrowable(process::close);
      assertThat(handed.await(5, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      Thread.currentThread()
          .setUncaughtExceptionHandler(before);
    }

    assertThat(thrown)
        .isNull();
    assertThat(failureThreads.get())
        .isSameAs(refusal);
    assertThat(callersHandler)
        .isEmpty();
  }

  @Test
  void unattendedFailureWithAnUnconfirmedEndIsSuppressedOntoItAndStartsNoThread() {
    IllegalStateException refusal = new IllegalStateException("the consumer refused the shared line");
    AtomicInteger started = new AtomicInteger();
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .pidfd(never())
        .unload(() -> joinQuietly(Thread.ofPlatform()
            .start(() -> buffer.get()
                .unattended("shared"))))
        .consumer(line -> {
          if (line.equals("shared")) {
            throw refusal;
          }
        })
        .failureThreads(failures -> {
          started.incrementAndGet();
          return CloseDiagnosticsSeams.SYSTEM.failureThreads()
              .apply(failures);
        })
        .build();
    self.set(process);

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isInstanceOf(SandboxEndUnconfirmedException.class);
    assertThat(thrown.getSuppressed())
        .contains(refusal);
    assertThat(started.get())
        .isZero();
  }

  @Test
  void processDeclaresOneConstructorWithNoBufferOfItsOwnAndEntersTheSessionsBufferOncePerClose() {
    Constructor<?>[] constructors = BwrapSandboxedProcess.class.getDeclaredConstructors();
    AtomicInteger enters = new AtomicInteger();
    BwrapSandboxedProcess process = rig()
        .ownLines(() -> {
          enters.incrementAndGet();
          return new BufferedLines(CloseDiagnosticsSeams.CAP);
        })
        .build();

    process.close();
    process.close();

    assertThat(constructors)
        .singleElement()
        .satisfies(constructor -> assertThat(constructor.getParameterTypes())
            .doesNotContain(CloseDiagnostics.class));
    assertThat(enters.get())
        .isEqualTo(2);
  }

  @Test
  void unattendedLineProducedOnTheClosingThreadIsBufferedAndItsFailureIsTheClosesToThrow() {
    IllegalStateException refusal = new IllegalStateException("the consumer refused");
    AtomicReference<BwrapSandboxedProcess> self = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .unload(() -> new UnattendedDiagnostics(buffer.get())
            .accept("from inside the close"))
        .consumer(line -> {
          if (line.equals("from inside the close")) {
            throw refusal;
          }
        })
        .build();
    self.set(process);

    Throwable thrown = catchThrowable(process::close);

    assertThat(thrown)
        .isSameAs(refusal);
  }

  @Test
  void pollFailureReportRaisedDuringTheWaitReachesTheConsumerOnlyAfterTheVerdict() {
    List<String> seen = new CopyOnWriteArrayList<>();
    AtomicReference<InitPidfd> pidfd = new AtomicReference<>();
    AtomicReference<CloseDiagnostics> sink = new AtomicReference<>();
    BwrapSandboxedProcess process = rig()
        .pidfdFrom(diagnostics -> {
          sink.set(diagnostics);
          pidfd.set(PidfdState.open(new RecordingPidfdBinding()
              .polling(0x8, 0x1), java.lang.ref.Cleaner.create(), 990_005, diagnostics));
          return pidfd.get();
        })
        .consumer(line -> {
          if (line.startsWith("polling the pidfd")) {
            seen.add("closed=" + (pidfd.get()
                .kill() != KillAnswer.SENT));
          }
        })
        .build();

    process.close();

    assertThat(seen)
        .containsExactly("closed=true");
  }

  private static void assertUnconfirmed(Throwable thrown, SandboxEndUnconfirmedReason reason) {
    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.reason())
            .isEqualTo(reason));
  }

  private static Supplier<PollOutcome> never() {
    return () -> PollOutcome.CLEAN;
  }

  private static SandboxEndScanOutcome carrying() {
    return SandboxEndScanOutcome.carrying(List.of(7001L), "pid 7001 carries its label");
  }

  private static SessionScan answering(SandboxEndScanOutcome... outcomes) {
    Queue<SandboxEndScanOutcome> left = new ConcurrentLinkedQueue<>(Arrays.asList(outcomes));
    return sessionId -> left.size() > 1 ? left.poll() : left.peek();
  }

  private static SessionScan scanning(AtomicBoolean scanned, SandboxEndScanOutcome... outcomes) {
    SessionScan answers = answering(outcomes);
    return sessionId -> {
      SandboxEndScanOutcome outcome = answers.scan(sessionId);
      scanned.set(true);
      return outcome;
    };
  }

  private static void joinQuietly(Thread thread) {
    try {
      thread.join(Duration.ofSeconds(5));
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private VerdictRig rig() {
    return new VerdictRig(sessions, delivered, pidfdEvents, afterTheRow, buffer);
  }
}
