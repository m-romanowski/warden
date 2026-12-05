package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class BwrapSessionSweepsTest {

  private static final Duration NEVER = Duration.ofHours(1);
  private static final Duration SHORT = Duration.ofMillis(50);
  private static final Duration SETTLE = Duration.ofMillis(120);

  @Test
  void firstOpenSweepsOnItsOwnThreadAndAnOpenInsideTheIntervalDoesNot() {
    AtomicInteger sweeps = new AtomicInteger();
    List<Thread> threads = new CopyOnWriteArrayList<>();
    BwrapSessionSweeps opens = new BwrapSessionSweeps(NEVER, (_, _) -> {
      sweeps.incrementAndGet();
      threads.add(Thread.currentThread());
    });

    opens.onOpen(_ -> {}, TestHostTools.SUDO);
    opens.onOpen(_ -> {}, TestHostTools.SUDO);

    assertThat(sweeps)
        .hasValue(1);
    assertThat(threads)
        .containsExactly(Thread.currentThread());
  }

  @Test
  void openAfterTheIntervalSweepsAgainOffTheLaunchPathAndReportReachesItsConsumer() throws Exception {
    AtomicInteger sweeps = new AtomicInteger();
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch inside = new CountDownLatch(1);
    List<String> threads = new CopyOnWriteArrayList<>();
    List<String> reported = new CopyOnWriteArrayList<>();
    BwrapSessionSweeps opens = new BwrapSessionSweeps(SHORT, (consumer, _) -> {
      if (sweeps.incrementAndGet() == 2) {
        threads.add(Thread.currentThread()
            .getName());
        consumer.accept("from the retry");
        inside.countDown();
        awaitQuietly(release);
      }
    });

    opens.onOpen(_ -> {}, TestHostTools.SUDO);
    Thread.sleep(SETTLE);
    opens.onOpen(reported::add, TestHostTools.SUDO);

    assertThat(inside.await(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(threads)
        .containsExactly("warden-sandbox-session-sweep");
    assertThat(reported)
        .containsExactly("from the retry");

    Thread.sleep(SETTLE);
    opens.onOpen(_ -> {}, TestHostTools.SUDO);
    Thread.sleep(SETTLE);
    assertThat(sweeps)
        .hasValue(2);
    release.countDown();
  }

  @Test
  void intervalRunsFromTheEndOfTheLastSweep() throws Exception {
    AtomicInteger sweeps = new AtomicInteger();
    BwrapSessionSweeps opens = new BwrapSessionSweeps(Duration.ofMillis(400), (_, _) -> {
      if (sweeps.incrementAndGet() == 1) {
        try {
          Thread.sleep(Duration.ofMillis(600));
        } catch (InterruptedException _) {
          Thread.currentThread()
              .interrupt();
        }
      }
    });

    opens.onOpen(_ -> {}, TestHostTools.SUDO);
    opens.onOpen(_ -> {}, TestHostTools.SUDO);
    Thread.sleep(SETTLE);

    assertThat(sweeps)
        .hasValue(1);
    Thread.sleep(Duration.ofMillis(400));
    opens.onOpen(_ -> {}, TestHostTools.SUDO);
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (sweeps.get() < 2 && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
    assertThat(sweeps)
        .hasValue(2);
  }

  @Test
  void consumerFailingOnTheFirstSweepReachesTheOpenerAndTheIntervalStillHolds() {
    IllegalStateException failure = new IllegalStateException("consumer refused");
    AtomicInteger sweeps = new AtomicInteger();
    BwrapSessionSweeps opens = new BwrapSessionSweeps(NEVER, (_, _) -> {
      sweeps.incrementAndGet();
      throw failure;
    });

    assertThat(catchThrowable(() -> opens.onOpen(_ -> {}, TestHostTools.SUDO)))
        .isSameAs(failure);
    opens.onOpen(_ -> {}, TestHostTools.SUDO);

    assertThat(sweeps)
        .hasValue(1);
  }

  @Test
  void failureOfRetryGoesToItsThreadsHandlerAndTheNextRetryRuns() throws Exception {
    AtomicInteger sweeps = new AtomicInteger();
    CountDownLatch third = new CountDownLatch(1);
    List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    IllegalStateException failure = new IllegalStateException("retry failed");
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, thrown) -> uncaught.add(thrown));
    BwrapSessionSweeps opens = new BwrapSessionSweeps(SHORT, (_, _) -> {
      int sweep = sweeps.incrementAndGet();
      if (sweep == 2) {
        throw failure;
      }
      if (sweep == 3) {
        third.countDown();
      }
    });

    try {
      opens.onOpen(_ -> {}, TestHostTools.SUDO);
      Thread.sleep(SETTLE);
      opens.onOpen(_ -> {}, TestHostTools.SUDO);
      Thread.sleep(SETTLE);
      opens.onOpen(_ -> {}, TestHostTools.SUDO);

      assertThat(third.await(5, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }

    assertThat(uncaught)
        .containsExactly(failure);
  }

  @Test
  void statedNumbersAreWhatTheSweepRunsOn() {
    assertThat(BwrapSessionStore.SWEEP_BOUND)
        .isEqualTo(Duration.ofSeconds(5));
    assertThat(BwrapSessionStore.SWEEP_RETRY_INTERVAL)
        .isEqualTo(Duration.ofSeconds(60));
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
