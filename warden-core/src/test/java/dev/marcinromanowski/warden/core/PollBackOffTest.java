package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.Test;

class PollBackOffTest {

  @Test
  void pausesAreOneHundredMicrosecondsForTheFirstTwentyMillisecondsThenDoubleUpToFiveMilliseconds() {
    long[] now = {1_000};
    List<Long> pauses = new ArrayList<>();
    PollBackOff backOff = new PollBackOff(() -> now[0], pause -> {
      pauses.add(pause);
      now[0] += pause;
    });

    for (int pause = 0; pause < 208; pause++) {
      backOff.pause();
    }

    List<Long> expected = new ArrayList<>(Collections.nCopies(200, micros(100)));
    expected.addAll(List.of(micros(200), micros(400), micros(800), micros(1600), micros(3200), micros(5000), micros(5000),
        micros(5000)));
    assertThat(pauses)
        .containsExactlyElementsOf(expected);
  }

  @Test
  void timeSpentOutsideThePausesCountsTowardTheYoungWindow() {
    long[] now = {0};
    List<Long> pauses = new ArrayList<>();
    PollBackOff backOff = new PollBackOff(() -> now[0], pauses::add);

    backOff.pause();
    now[0] += TimeUnit.MILLISECONDS.toNanos(20);
    backOff.pause();
    backOff.pause();

    assertThat(pauses)
        .containsExactly(micros(100), micros(200), micros(400));
  }

  @Test
  void backOffThatTheHostsCaptureUsesParksForAtLeastEachPauseItAsksFor() {
    startWithNoWakeupLeft();
    PollBackOff backOff = hostCapturesBackOff();
    List<Long> asked = new ArrayList<>();
    List<String> shorter = new ArrayList<>();

    long parkedInAll = 0;
    for (int pause = 0; pause < 208; pause++) {
      long pauseBegan = System.nanoTime();
      long interval = backOff.pause();
      long parked = System.nanoTime() - pauseBegan;
      parkedInAll += parked;
      asked.add(interval);
      if (parked < interval) {
        shorter.add("pause " + pause + " asked " + interval + " ns and parked " + parked + " ns");
      }
    }

    assertThat(shorter)
        .isEmpty();
    assertThat(asked)
        .startsWith(micros(100))
        .endsWith(micros(5000));
    assertThat(parkedInAll)
        .isGreaterThanOrEqualTo(TimeUnit.MILLISECONDS.toNanos(20));
  }

  @Test
  void startHelperLeavesNoWakeupFromAnInterruptSoPauseZeroParksItsWholeInterval() {
    Thread.currentThread()
        .interrupt();
    startWithNoWakeupLeft();
    PollBackOff backOff = hostCapturesBackOff();

    long pauseBegan = System.nanoTime();
    long interval = backOff.pause();
    long parked = System.nanoTime() - pauseBegan;

    assertThat(parked)
        .isGreaterThanOrEqualTo(interval);
  }

  private static void startWithNoWakeupLeft() {
    Thread.interrupted();
    LockSupport.parkNanos(1);
  }

  private static PollBackOff hostCapturesBackOff() {
    return NamespaceInitCapture.onThisHost((_, _) -> new FakeInitPidfd(), SandboxTimeouts.defaults())
        .newWait(new InterruptRecord())
        .pauses();
  }

  private static long micros(long count) {
    return TimeUnit.MICROSECONDS.toNanos(count);
  }
}
