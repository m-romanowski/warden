package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class GuardReportsTest {

  @Test
  void reportsArriveInOrderAndFinishingDeliversWhatIsWaiting() throws Exception {
    List<String> delivered = new CopyOnWriteArrayList<>();
    GuardReports reports = new GuardReports(delivered::add);

    reports.offer("first");
    reports.offer("second");
    reports.finish();
    reports.awaitDelivered(Duration.ofSeconds(5));

    assertThat(delivered)
        .containsExactly("first", "second");
  }

  @Test
  void whileTheConsumerIsBlockedTheOldestAreDroppedAndTheNextReportCountsThem() throws Exception {
    List<String> delivered = new CopyOnWriteArrayList<>();
    CountDownLatch inside = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    GuardReports reports = new GuardReports(message -> {
      inside.countDown();
      try {
        release.await();
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
      delivered.add(message);
    });

    reports.offer("held");
    assertThat(inside.await(5, TimeUnit.SECONDS))
        .isTrue();
    int more = GuardReports.KEPT_WHILE_BLOCKED + 3;
    for (int report = 0; report < more; report++) {
      reports.offer("report " + report);
    }
    release.countDown();
    reports.finish();
    reports.awaitDelivered(Duration.ofSeconds(5));

    assertThat(delivered)
        .hasSize(GuardReports.KEPT_WHILE_BLOCKED + 1);
    assertThat(delivered.get(1))
        .isEqualTo("3 earlier bind guard reports were dropped while the consumer was blocked. report 3");
    assertThat(delivered.getLast())
        .isEqualTo("report " + (more - 1));
  }

  @Test
  void statedNumberIsWhatTheReportsKeep() {
    assertThat(GuardReports.KEPT_WHILE_BLOCKED)
        .isEqualTo(16);
  }

  @Test
  void consumerThatThrowsLeavesLaterReportsDelivered() throws Exception {
    List<String> delivered = new CopyOnWriteArrayList<>();
    GuardReports reports = new GuardReports(message -> {
      if (message.equals("refused")) {
        throw new IllegalStateException("consumer refused");
      }
      delivered.add(message);
    });
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> {});
    try {
      reports.offer("refused");
      reports.offer("after");
      reports.finish();
      reports.awaitDelivered(Duration.ofSeconds(5));
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }

    assertThat(delivered)
        .containsExactly("after");
  }
}
