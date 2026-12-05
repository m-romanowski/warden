package dev.marcinromanowski.warden.core;

import java.time.Duration;

record LateWake(String lateWait, long lateMillis, long closeWaitMillis) {

  static final Duration TIMER_MARGIN = Duration.ofMillis(250);

  static LateWake ofTheDeliveryWait(long closingNanos, Duration closeWait) {
    long took = Duration.ofNanos(System.nanoTime() - closingNanos)
        .toMillis();
    return new LateWake("the wait for the blocked consumer's delivery, the last of the close", took - closeWait.toMillis(),
        closeWait.toMillis());
  }

  boolean withinTheTimerMargin() {
    return lateMillis >= 0 && lateMillis < TIMER_MARGIN.toMillis();
  }
}
