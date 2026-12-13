package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.Test;

class WardenThreadsTest {

  private static final String NAME = "warden-threads-under-test";

  @Test
  void threadStartedUnderTheNameOfOneThatEndedCountsAsNew() throws Exception {
    CountDownLatch firstMayEnd = new CountDownLatch(1);
    Thread first = OutboxRig.started(NAME, () -> OutboxRig.await(firstMayEnd));
    final List<LiveThread> before = WardenThreads.live();
    firstMayEnd.countDown();
    assertThat(first.join(Duration.ofSeconds(10)))
        .isTrue();
    CountDownLatch secondMayEnd = new CountDownLatch(1);
    Thread second = OutboxRig.started(NAME, () -> OutboxRig.await(secondMayEnd));
    try {
      assertThat(WardenThreads.since(before))
          .contains(NAME);
    } finally {
      secondMayEnd.countDown();
      second.join(Duration.ofSeconds(10));
    }
  }
}
