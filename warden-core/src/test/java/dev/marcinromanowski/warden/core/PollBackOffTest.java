package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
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
  void backOffThatTheHostsCaptureUsesParksForAtLeastThePausesItAsksFor() {
    PollBackOff backOff = NamespaceInitCapture.hostPauses();
    long began = System.nanoTime();

    for (int pause = 0; pause < 200; pause++) {
      backOff.pause();
    }

    assertThat(System.nanoTime() - began)
        .isGreaterThanOrEqualTo(TimeUnit.MILLISECONDS.toNanos(20));
  }

  private static long micros(long count) {
    return TimeUnit.MICROSECONDS.toNanos(count);
  }
}
