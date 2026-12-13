package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.Test;

class NetworkDecisionsTest {

  private final CountDownLatch asked = new CountDownLatch(1);
  private final CountDownLatch cancelEntered = new CountDownLatch(1);
  private final CountDownLatch releaseCancel = new CountDownLatch(1);
  private final List<Thread> cancelledOn = new CopyOnWriteArrayList<>();
  private final NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.of(_ -> {
    asked.countDown();
    return new BlockingCancel(cancelledOn, cancelEntered, releaseCancel);
  }), "decisions-test");

  @Test
  void closeLeavesTheAnswersCancellationToAnAskThread() throws InterruptedException {
    decisions.decide(CanonicalHost.of("asked.example"), 443);
    OutboxRig.await(asked);
    awaitPendingAnswer();

    Thread closer = OutboxRig.started("closer", decisions::close);

    assertThat(OutboxRig.joined(closer))
        .isTrue();
    OutboxRig.await(cancelEntered);
    assertThat(cancelledOn)
        .first()
        .satisfies(thread -> assertThat(thread.isVirtual())
            .isTrue());
    releaseCancel.countDown();
  }

  @Test
  void closeLeavesTheDenialsCancellationToAnAskThread() throws InterruptedException {
    final CompletableFuture<Decision> decision = decisions.decide(CanonicalHost.of("asked.example"), 443);
    OutboxRig.await(asked);
    awaitPendingAnswer();
    Thread closer = OutboxRig.started("closer", decisions::close);
    assertThat(OutboxRig.joined(closer))
        .isTrue();

    releaseCancel.countDown();

    assertThat(decision.join())
        .isEqualTo(Decision.DENY);
    long deadline = System.nanoTime() + OutboxRig.DEADLOCK.toNanos();
    while (cancelledOn.size() < 2 && System.nanoTime() < deadline) {
      Thread.sleep(1);
    }
    assertThat(cancelledOn)
        .hasSize(2)
        .allSatisfy(thread -> assertThat(thread.isVirtual())
            .isTrue())
        .doesNotContain(closer);
  }

  private void awaitPendingAnswer() throws InterruptedException {
    long deadline = System.nanoTime() + OutboxRig.DEADLOCK.toNanos();
    while (decisions.pendingCount() < 2 && System.nanoTime() < deadline) {
      Thread.sleep(1);
    }
  }
}
