package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

final class SampledClock {

  static final long LONGEST_STEP_NANOS = TimeUnit.MILLISECONDS.toNanos(250);
  static final int STEPS_PER_BOUND = 8;

  private final LongSupplier time;
  private final long step;
  private long last;
  private long counted;

  SampledClock(LongSupplier time, Duration bound) {
    this.time = time;
    this.step = Math.min(LONGEST_STEP_NANOS, bound.toNanos() / STEPS_PER_BOUND);
    this.last = time.getAsLong();
  }

  long sample() {
    long now = time.getAsLong();
    counted += Math.min(now - last, step);
    last = now;
    return counted;
  }

  long counted() {
    return counted;
  }

  long step() {
    return step;
  }
}
