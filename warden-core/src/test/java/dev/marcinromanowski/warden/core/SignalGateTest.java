package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class SignalGateTest {

  private final SignalGate gate = new SignalGate();
  private final List<String> sent = new CopyOnWriteArrayList<>();
  private final CountDownLatch sending = new CountDownLatch(1);
  private final CountDownLatch finishTheSend = new CountDownLatch(1);

  @Test
  void termAskedWhileTheKillWaitsForTheTermBeingSentNeverRunsNorWaits() throws Exception {
    final Thread round = roundWhoseFirstTermIsHeldThenSends("the round's next TERM");
    final Thread killer = parkedKill();
    Thread asking = Thread.ofPlatform()
        .daemon()
        .start(() -> gate.term(() -> sent.add("a TERM asked once the kill waits")));

    boolean askReturnedWhileTheSendWasHeld = asking.join(Duration.ofSeconds(1));
    final boolean killReturnedWhileTheSendWasHeld = killer.join(Duration.ofMillis(100));
    finishTheSend.countDown();

    assertThat(round.join(Duration.ofSeconds(5)) && killer.join(Duration.ofSeconds(5)) && asking.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(askReturnedWhileTheSendWasHeld)
        .isTrue();
    assertThat(killReturnedWhileTheSendWasHeld)
        .isFalse();
    assertThat(sent)
        .containsExactly("the TERM being sent");
  }

  @Test
  void termAskedBeforeTheKillButStillWaitingForTheGateDoesNotRunOnceTheKillWasEntered() throws Exception {
    final Thread round = roundWhoseFirstTermIsHeldThenSends("the round's next TERM");
    Thread asking = Thread.ofPlatform()
        .daemon()
        .start(() -> gate.term(() -> sent.add("a TERM asked before the kill")));
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (asking.getState() != Thread.State.BLOCKED && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(1);
    }
    final Thread killer = parkedKill();

    finishTheSend.countDown();

    assertThat(round.join(Duration.ofSeconds(5)) && killer.join(Duration.ofSeconds(5)) && asking.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(sent)
        .containsExactly("the TERM being sent");
  }

  @Test
  void killBetweenTwoTermsOfOneRoundStopsTheRoundsNextTerm() throws Exception {
    CountDownLatch between = new CountDownLatch(1);
    CountDownLatch goOn = new CountDownLatch(1);
    final Thread round = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          gate.term(() -> sent.add("first"));
          between.countDown();
          awaitQuietly(goOn);
          gate.term(() -> sent.add("second"));
        });
    assertThat(between.await(5, TimeUnit.SECONDS))
        .isTrue();

    gate.killing();
    goOn.countDown();

    assertThat(round.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(sent)
        .containsExactly("first");
  }

  @Test
  void termAskedAfterTheKillNeverRuns() {
    gate.killing();

    gate.term(() -> sent.add("after the kill"));

    assertThat(sent)
        .isEmpty();
  }

  @Test
  void killFromInsideTermReturnsAndNoTermFollows() {
    gate.term(() -> {
      sent.add("the TERM whose handle calls back");
      gate.killing();
      gate.term(() -> sent.add("a TERM after the kill"));
    });
    gate.term(() -> sent.add("the round's next TERM"));

    assertThat(sent)
        .containsExactly("the TERM whose handle calls back");
  }

  @Test
  void secondKillWhileTheFirstWaitsReturnsOnceTheTermUnderWayEnds() throws Exception {
    final Thread round = roundWhoseFirstTermIsHeldThenSends("the round's next TERM");
    final Thread first = parkedKill();
    final Thread second = parkedKill();

    boolean eitherReturnedWhileTheSendWasHeld = first.join(Duration.ofMillis(100)) || second.join(Duration.ofMillis(100));
    finishTheSend.countDown();

    assertThat(round.join(Duration.ofSeconds(5)) && first.join(Duration.ofSeconds(5)) && second.join(Duration.ofSeconds(5)))
        .isTrue();
    assertThat(eitherReturnedWhileTheSendWasHeld)
        .isFalse();
    assertThat(sent)
        .containsExactly("the TERM being sent");
  }

  @Test
  void killOnAnInterruptedThreadStillShutsTheGateAndKeepsTheStatus() {
    Thread.currentThread()
        .interrupt();

    gate.killing();
    boolean kept = Thread.interrupted();
    gate.term(() -> sent.add("after the kill"));

    assertThat(kept)
        .isTrue();
    assertThat(sent)
        .isEmpty();
  }

  private Thread roundWhoseFirstTermIsHeldThenSends(String next) throws InterruptedException {
    final Thread round = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          gate.term(() -> {
            sent.add("the TERM being sent");
            sending.countDown();
            awaitQuietly(finishTheSend);
          });
          gate.term(() -> sent.add(next));
        });
    assertThat(sending.await(5, TimeUnit.SECONDS))
        .isTrue();
    return round;
  }

  private Thread parkedKill() throws InterruptedException {
    Thread killer = Thread.ofPlatform()
        .daemon()
        .start(gate::killing);
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (killer.getState() != Thread.State.BLOCKED && System.nanoTime() - deadline < 0) {
      TimeUnit.MILLISECONDS.sleep(1);
    }
    assertThat(killer.getState())
        .isEqualTo(Thread.State.BLOCKED);
    return killer;
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(10, TimeUnit.SECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
