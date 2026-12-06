package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SessionProcessStarterTest {

  private static final Duration LONG_BOUND = Duration.ofSeconds(30);
  private static final Duration SHORT_BOUND = Duration.ofMillis(300);
  private static final String PROCESS_START = KernelEnvironment.PROCESS_START_PROPERTY;

  private final CountDownLatch release = new CountDownLatch(1);
  private String previous;

  @BeforeEach
  void rememberTheProperty() {
    previous = System.getProperty(PROCESS_START);
  }

  @AfterEach
  void restoreTheProperty() {
    release.countDown();
    if (previous == null) {
      System.clearProperty(PROCESS_START);
    } else {
      System.setProperty(PROCESS_START, previous);
    }
  }

  private static SessionProcessStarter starter(Duration bound) {
    return new SessionProcessStarter(bound, serve -> SandboxThreads.namedDaemonThread("starter-under-test", serve));
  }

  private static Process stub() {
    return new ForcedStubProcess(Optional.empty());
  }

  private void awaitRelease() {
    boolean interrupted = false;
    while (release.getCount() > 0) {
      try {
        release.await();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  @Test
  void everyStartRunsOnTheOneNamedDaemonThreadWhateverCallsIt() throws Exception {
    List<Thread> threads = new CopyOnWriteArrayList<>();
    SessionProcessStarter shared = SessionProcessStarter.shared();
    Thread other = new Thread(() -> shared.start(() -> {
      threads.add(Thread.currentThread());
      return stub();
    }));

    other.start();
    other.join();
    shared.start(() -> {
      threads.add(Thread.currentThread());
      return stub();
    });

    assertThat(threads)
        .hasSize(2)
        .allSatisfy(thread -> {
          assertThat(thread.getName())
              .isEqualTo("warden-sandbox-session-start");
          assertThat(thread.isDaemon())
              .isTrue();
          assertThat(thread.isAlive())
              .isTrue();
        })
        .doesNotContain(Thread.currentThread(), other);
    assertThat(threads.getFirst())
        .isSameAs(threads.getLast());
  }

  @Test
  void theCallerGetsTheProcessTheStartReturned() {
    Process started = stub();

    assertThat(starter(LONG_BOUND).start(() -> started))
        .isSameAs(started);
  }

  @Test
  void failureOfTheStartComesOutAsItselfAndTheThreadGoesOn() {
    SessionProcessStarter starter = starter(LONG_BOUND);
    SandboxEstablishmentException refused = new SandboxEstablishmentException("refused");
    StubError error = new StubError();

    assertThat(catchThrowable(() -> starter.start(() -> {
      throw refused;
    })))
        .isSameAs(refused);
    assertThat(catchThrowable(() -> starter.start(() -> {
      throw error;
    })))
        .isSameAs(error);
    Process started = stub();
    assertThat(starter.start(() -> started))
        .isSameAs(started);
  }

  @Test
  void interruptedCallerIsRefusedAtOnceWhileTheStartRunsTheStartItThenMakesIsDestroyedAndTheCallerKeepsItsStatus()
      throws Exception {
    SessionProcessStarter starter = starter(LONG_BOUND);
    AtomicReference<Process> late = new AtomicReference<>();
    CountDownLatch finished = new CountDownLatch(1);
    CountDownLatch began = new CountDownLatch(1);
    Thread caller = Thread.currentThread();
    Thread interrupter = Thread.ofPlatform()
        .start(() -> {
          try {
            began.await();
          } catch (InterruptedException _) {
            return;
          }
          caller.interrupt();
        });
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> starter.start(() -> {
      began.countDown();
      awaitRelease();
      try {
        late.set(TestProcesses.start(List.of("/bin/sleep", "30")));
        return late.get();
      } catch (Exception e) {
        throw new IllegalStateException(e);
      } finally {
        finished.countDown();
      }
    }));
    final boolean kept = Thread.interrupted();
    final Duration took = Duration.ofNanos(System.nanoTime() - begun);
    release.countDown();
    interrupter.join();

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .isInstanceOf(AbandonedStart.class)
        .hasCauseInstanceOf(InterruptedException.class);
    assertThat(took)
        .isLessThan(Duration.ofSeconds(5));
    assertThat(kept)
        .isTrue();
    assertThat(finished.await(10, TimeUnit.SECONDS))
        .isTrue();
    assertThat(late.get()
        .waitFor(10, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void interruptingTheThreadItselfDoesNotEndIt() {
    AtomicReference<Thread> thread = new AtomicReference<>();
    SessionProcessStarter starter = starter(LONG_BOUND);
    starter.start(() -> {
      thread.set(Thread.currentThread());
      Thread.currentThread()
          .interrupt();
      return stub();
    });
    thread.get()
        .interrupt();

    Process started = stub();

    assertThat(starter.start(() -> started))
        .isSameAs(started);
    assertThat(thread.get()
        .isAlive())
        .isTrue();
  }

  @Test
  void blockedStartIsRefusedAtTheBoundAndTheThreadDestroysWhatItThenStarted() throws Exception {
    SessionProcessStarter starter = starter(SHORT_BOUND);
    AtomicReference<Process> late = new AtomicReference<>();
    CountDownLatch finished = new CountDownLatch(1);
    long startedNanos = System.nanoTime();

    Throwable thrown = catchThrowable(() -> starter.start(() -> {
      awaitRelease();
      try {
        late.set(TestProcesses.start(List.of("/bin/sleep", "30")));
        return late.get();
      } catch (Exception e) {
        throw new IllegalStateException(e);
      } finally {
        finished.countDown();
      }
    }));

    assertThat(Duration.ofNanos(System.nanoTime() - startedNanos))
        .isGreaterThanOrEqualTo(SHORT_BOUND);
    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("did not finish within 300 ms on thread starter-under-test");
    release.countDown();
    assertThat(finished.await(10, TimeUnit.SECONDS))
        .isTrue();
    assertThat(late.get()
        .waitFor(10, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void startAbandonedWhileItRunsReportsItsEndOnlyAfterItKilledTheProcessItThenMade() throws Exception {
    SessionProcessStarter starter = starter(SHORT_BOUND);
    CountDownLatch ended = new CountDownLatch(1);
    List<String> events = new CopyOnWriteArrayList<>();
    Process late = new RecordingProcess(events);

    Throwable thrown = catchThrowable(() -> starter.start(() -> {
      awaitRelease();
      return late;
    }));
    SessionStartAbandonedException abandoned = (SessionStartAbandonedException) thrown;
    abandoned.afterTheStartEnds(_ -> {
      events.add("ended");
      ended.countDown();
    });
    release.countDown();

    assertThat(ended.await(10, TimeUnit.SECONDS))
        .isTrue();
    assertThat(events)
        .containsExactly("killed", "ended");
  }

  @Test
  void startRefusedBeforeItBeganSaysItWasNeverStartedAndIsReleasedAtOnce() throws Exception {
    SessionProcessStarter starter = starter(SHORT_BOUND);
    CountDownLatch begun = new CountDownLatch(1);
    final Thread blocking = Thread.ofPlatform()
        .start(() -> catchThrowable(() -> starter.start(() -> {
          begun.countDown();
          awaitRelease();
          return stub();
        })));
    assertThat(begun.await(5, TimeUnit.SECONDS))
        .isTrue();

    Throwable thrown = catchThrowable(() -> starter.start(SessionProcessStarterTest::stub));
    release.countDown();
    blocking.join();

    assertThat(thrown)
        .hasMessageContaining("never began")
        .hasMessageContaining("released at once")
        .hasMessageNotContaining("released only after that");
  }

  @Test
  void startAbandonedWhileItRunsReportsItsEndOnlyOnceItReturns() throws Exception {
    SessionProcessStarter starter = starter(SHORT_BOUND);
    CountDownLatch ended = new CountDownLatch(1);

    Throwable thrown = catchThrowable(() -> starter.start(() -> {
      awaitRelease();
      return stub();
    }));
    SessionStartAbandonedException abandoned = (SessionStartAbandonedException) thrown;
    abandoned.afterTheStartEnds(_ -> ended.countDown());
    boolean endedBeforeTheReturn = ended.await(300, TimeUnit.MILLISECONDS);
    release.countDown();

    assertThat(endedBeforeTheReturn)
        .isFalse();
    assertThat(ended.await(10, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void startAbandonedBeforeItBeganReportsItsEndAtOnce() throws Exception {
    SessionProcessStarter starter = starter(SHORT_BOUND);
    CountDownLatch begun = new CountDownLatch(1);
    final Thread blocking = Thread.ofPlatform()
        .start(() -> catchThrowable(() -> starter.start(() -> {
          begun.countDown();
          awaitRelease();
          return stub();
        })));
    assertThat(begun.await(5, TimeUnit.SECONDS))
        .isTrue();
    CountDownLatch ended = new CountDownLatch(1);

    Throwable thrown = catchThrowable(() -> starter.start(SessionProcessStarterTest::stub));
    SessionStartAbandonedException abandoned = (SessionStartAbandonedException) thrown;
    abandoned.afterTheStartEnds(_ -> ended.countDown());
    long left = ended.getCount();
    release.countDown();
    blocking.join();

    assertThat(left)
        .isZero();
  }

  @Test
  void laterStartBehindBlockedOneWaitsItsWholeBoundIsRefusedAndNeverRuns() throws Exception {
    SessionProcessStarter starter = starter(SHORT_BOUND);
    AtomicInteger laterRuns = new AtomicInteger();
    CountDownLatch blocking = new CountDownLatch(1);
    Thread first = new Thread(() -> catchThrowable(() -> starter.start(() -> {
      blocking.countDown();
      awaitRelease();
      return stub();
    })));
    first.start();
    assertThat(blocking.await(5, TimeUnit.SECONDS))
        .isTrue();
    long startedNanos = System.nanoTime();

    Throwable later = catchThrowable(() -> starter.start(() -> {
      laterRuns.incrementAndGet();
      return stub();
    }));

    assertThat(Duration.ofNanos(System.nanoTime() - startedNanos))
        .isGreaterThanOrEqualTo(SHORT_BOUND);
    assertThat(later)
        .isInstanceOf(SandboxEstablishmentException.class);
    release.countDown();
    first.join();
    Process started = stub();
    assertThat(starter.start(() -> started))
        .isSameAs(started);
    assertThat(laterRuns)
        .hasValue(0);
  }

  @Test
  void laterStartWhoseBoundHasNotRunOutRunsOnceTheBlockedOneEnds() throws Exception {
    SessionProcessStarter starter = starter(LONG_BOUND);
    CountDownLatch blocking = new CountDownLatch(1);
    Thread first = new Thread(() -> catchThrowable(() -> starter.start(() -> {
      blocking.countDown();
      awaitRelease();
      return stub();
    })));
    first.start();
    assertThat(blocking.await(5, TimeUnit.SECONDS))
        .isTrue();
    Thread releasing = new Thread(() -> {
      SandboxedPayloadRows.pause(SHORT_BOUND);
      release.countDown();
    });
    releasing.start();
    Process started = stub();

    assertThat(starter.start(() -> started))
        .isSameAs(started);
    first.join();
    releasing.join();
  }

  @Test
  void launchQueuedAfterTheBlockedStartsBoundRanOutIsRefusedAtItsOwnWhileTheThreadStaysBlocked() throws Exception {
    SessionProcessStarter starter = starter(SHORT_BOUND);
    CountDownLatch blocking = new CountDownLatch(1);
    Thread first = new Thread(() -> catchThrowable(() -> starter.start(() -> {
      blocking.countDown();
      awaitRelease();
      return stub();
    })));
    first.start();
    assertThat(blocking.await(5, TimeUnit.SECONDS))
        .isTrue();
    Thread.sleep(SHORT_BOUND.multipliedBy(2));
    long queued = System.nanoTime();

    Throwable later = catchThrowable(() -> starter.start(SessionProcessStarterTest::stub));

    assertThat(later)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(Duration.ofNanos(System.nanoTime() - queued))
        .isGreaterThanOrEqualTo(SHORT_BOUND);
    release.countDown();
    first.join();
  }

  @Test
  void threadThatIsDeadIsRefusalNamingIt() throws Exception {
    AtomicReference<Thread> dead = new AtomicReference<>();
    SessionProcessStarter starter = new SessionProcessStarter(LONG_BOUND, _ -> {
      dead.set(new Thread(() -> {}, "the-dead-thread"));
      return dead.get();
    });
    dead.get()
        .join();

    assertThat(catchThrowable(() -> starter.start(SessionProcessStarterTest::stub)))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Thread the-dead-thread is dead");
  }

  @Test
  void threadThatDiesWhileTheCallerWaitsIsRefusalLongBeforeTheBound() {
    SessionProcessStarter starter = new SessionProcessStarter(LONG_BOUND, _ -> new Thread(() -> {
      try {
        Thread.sleep(Duration.ofMillis(200));
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
    }, "the-dying-thread"));
    long startedNanos = System.nanoTime();

    assertThat(catchThrowable(() -> starter.start(SessionProcessStarterTest::stub)))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Thread the-dying-thread is dead");
    assertThat(Duration.ofNanos(System.nanoTime() - startedNanos))
        .isLessThan(LONG_BOUND);
  }

  @Test
  void theKernelHostStartsThroughTheDedicatedThread(@TempDir Path scratch) {
    System.setProperty(PROCESS_START, KernelEnvironment.REFUSE_PROCESS_START);
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();

    KernelBwrapLaunchHost host = new KernelBwrapLaunchHost();

    Throwable thrown = catchThrowable(() -> host.start(request, List.of("/bin/sh")));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(thrown.getStackTrace())
        .anyMatch(frame -> frame.getClassName()
            .equals(SessionStart.class.getName()));
  }

  @Test
  void statedNumbersAreWhatTheStarterRunsOn() {
    assertThat(SessionProcessStarter.START_BOUND)
        .isEqualTo(Duration.ofSeconds(30));
    assertThat(SessionProcessStarter.THREAD_NAME)
        .isEqualTo("warden-sandbox-session-start");
  }
}
