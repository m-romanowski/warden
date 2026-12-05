package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class ReleaseOnceTest {

  private final ReleaseOnce once = new ReleaseOnce();
  private final CountDownLatch releasing = new CountDownLatch(1);
  private final CountDownLatch finish = new CountDownLatch(1);
  private final AtomicBoolean releaseEnded = new AtomicBoolean();
  private final AtomicInteger runs = new AtomicInteger();
  private final AtomicBoolean waiterSawTheReleaseEnded = new AtomicBoolean();
  private final AtomicBoolean waiterKeptTheStatus = new AtomicBoolean();

  @Test
  void waiterReturnsOnlyOnceTheReleaseItCameDuringHasEnded() throws Exception {
    final Thread runner = runnerHeldInItsRelease();
    Thread waiter = waiterParkedOnTheRelease(false);

    boolean returnedDuringTheRelease = waiter.join(Duration.ofMillis(200));
    finish.countDown();

    assertThat(runner.join(Duration.ofSeconds(5)) && waiter.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(returnedDuringTheRelease)
        .isFalse();
    assertThat(waiterSawTheReleaseEnded)
        .isTrue();
    assertThat(runs)
        .hasValue(1);
  }

  @Test
  void waiterInterruptedWhileItWaitsStillReturnsOnlyOnceTheReleaseHasEnded() throws Exception {
    final Thread runner = runnerHeldInItsRelease();
    Thread waiter = waiterParkedOnTheRelease(false);

    waiter.interrupt();
    boolean returnedDuringTheRelease = waiter.join(Duration.ofMillis(200));
    finish.countDown();

    assertThat(runner.join(Duration.ofSeconds(5)) && waiter.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(returnedDuringTheRelease)
        .isFalse();
    assertThat(waiterSawTheReleaseEnded)
        .isTrue();
    assertThat(runs)
        .hasValue(1);
  }

  @Test
  void waiterInterruptedWhileItWaitsKeepsTheStatus() throws Exception {
    final Thread runner = runnerHeldInItsRelease();
    Thread waiter = waiterParkedOnTheRelease(false);

    waiter.interrupt();
    TimeUnit.MILLISECONDS.sleep(50);
    finish.countDown();

    assertThat(runner.join(Duration.ofSeconds(5)) && waiter.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(waiterKeptTheStatus)
        .isTrue();
  }

  @Test
  void waiterInterruptedBeforeItCallsStillWaitsAndKeepsTheStatus() throws Exception {
    final Thread runner = runnerHeldInItsRelease();
    Thread waiter = waiterParkedOnTheRelease(true);

    boolean returnedDuringTheRelease = waiter.join(Duration.ofMillis(200));
    finish.countDown();

    assertThat(runner.join(Duration.ofSeconds(5)) && waiter.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(returnedDuringTheRelease)
        .isFalse();
    assertThat(waiterSawTheReleaseEnded)
        .isTrue();
    assertThat(waiterKeptTheStatus)
        .isTrue();
  }

  @Test
  void releasingThreadCallingAgainReturnsAtOnceAndRunsNothing() {
    once.run(() -> {
      runs.incrementAndGet();
      once.run(runs::incrementAndGet);
    });

    assertThat(runs)
        .hasValue(1);
  }

  @Test
  void callAfterTheReleaseEndedRunsNothing() {
    once.run(runs::incrementAndGet);

    once.run(runs::incrementAndGet);

    assertThat(runs)
        .hasValue(1);
  }

  @Test
  void releaseThatThrowsIsThrownToItsRunnerOnlyAndIsNotRunAgain() throws Exception {
    IllegalStateException failure = new IllegalStateException("release failed");
    AtomicReference<Throwable> byTheRunner = new AtomicReference<>();
    final Thread runner = Thread.ofPlatform()
        .daemon()
        .start(() -> byTheRunner.set(catchThrowable(() -> once.run(() -> {
          runs.incrementAndGet();
          releasing.countDown();
          awaitQuietly(finish);
          throw failure;
        }))));
    assertThat(releasing.await(5, TimeUnit.SECONDS))
        .isTrue();
    AtomicReference<Throwable> byTheWaiter = new AtomicReference<>();
    Thread waiter = Thread.ofPlatform()
        .daemon()
        .start(() -> byTheWaiter.set(catchThrowable(() -> once.run(runs::incrementAndGet))));
    awaitWaiting(waiter);
    finish.countDown();

    assertThat(runner.join(Duration.ofSeconds(5)) && waiter.join(Duration.ofSeconds(5)))
        .isTrue();
    Throwable byLaterCall = catchThrowable(() -> once.run(runs::incrementAndGet));

    assertThat(byTheRunner.get())
        .isSameAs(failure);
    assertThat(byTheWaiter.get())
        .isNull();
    assertThat(byLaterCall)
        .isNull();
    assertThat(runs)
        .hasValue(1);
  }

  private Thread runnerHeldInItsRelease() throws InterruptedException {
    final Thread runner = Thread.ofPlatform()
        .daemon()
        .start(() -> once.run(() -> {
          runs.incrementAndGet();
          releasing.countDown();
          awaitQuietly(finish);
          releaseEnded.set(true);
        }));
    assertThat(releasing.await(5, TimeUnit.SECONDS))
        .isTrue();
    return runner;
  }

  private Thread waiterParkedOnTheRelease(boolean interruptedBeforeTheCall) throws InterruptedException {
    CountDownLatch interruptedBefore = new CountDownLatch(1);
    Thread waiter = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          if (interruptedBeforeTheCall) {
            Thread.currentThread()
                .interrupt();
          }
          interruptedBefore.countDown();
          once.run(runs::incrementAndGet);
          waiterSawTheReleaseEnded.set(releaseEnded.get());
          waiterKeptTheStatus.set(Thread.currentThread()
              .isInterrupted());
        });
    assertThat(interruptedBefore.await(5, TimeUnit.SECONDS))
        .isTrue();
    if (!interruptedBeforeTheCall) {
      awaitWaiting(waiter);
    }
    return waiter;
  }

  private static void awaitWaiting(Thread thread) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (thread.getState() != Thread.State.WAITING && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(1);
    }
    assertThat(thread.getState())
        .isEqualTo(Thread.State.WAITING);
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(5, TimeUnit.SECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
