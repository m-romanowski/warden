package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

class GuardReportsTest {

  private final OutboxRig rig = new OutboxRig();
  private final GuardReports reports = new GuardReports(rig.outbox.guardSinks());

  @Test
  void reportsArriveInOrderAndFinishingLeavesWhatIsAppended() throws InterruptedException {
    rig.outbox.handOver();

    reports.offer("first");
    reports.offerRepeating("second");
    reports.offerActReport("third");
    reports.finish();
    reports.awaitFinishing();
    rig.outbox.torndown();

    assertThat(OutboxRig.joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactly("first", "second", "third");
  }

  @Test
  void whileTheConsumerIsBlockedRepeatingReportsBeyondTheBoundAreCountedInOnePlaceholder() throws InterruptedException {
    CountDownLatch entered = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    rig.holdOn("blocking", entered, release);
    rig.outbox.handOver();
    reports.offer("blocking");
    OutboxRig.await(entered);
    int more = GuardReports.KEPT_WHILE_BLOCKED + 3;

    IntStream.range(0, more)
        .forEach(i -> reports.offerRepeating("no answer " + i));
    reports.offer("decision");
    release.countDown();
    rig.outbox.torndown();

    assertThat(OutboxRig.joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.delivered())
        .hasSize(GuardReports.KEPT_WHILE_BLOCKED + 3)
        .endsWith(LineClass.REPEATING.droppedHere(3), "decision");
  }

  @Test
  void statedNumberIsWhatTheRepeatingClassKeeps() {
    assertThat(LineClass.REPEATING.bound())
        .isEqualTo(GuardReports.KEPT_WHILE_BLOCKED)
        .isEqualTo(16);
  }

  @Test
  void consumerThatThrowsLeavesLaterReportsDeliveredByTheDrainer() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused first");
    rig.failOn("first", refused);
    rig.outbox.handOver();

    reports.offer("first");
    reports.offer("second");
    reports.end();
    reports.offer("after the end");
    rig.outbox.torndown();

    assertThat(OutboxRig.joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactly("first", "second");
    assertThat(rig.drainerHandled)
        .containsExactly(refused);
    assertThat(List.copyOf(rig.defects))
        .isEmpty();
  }
}
