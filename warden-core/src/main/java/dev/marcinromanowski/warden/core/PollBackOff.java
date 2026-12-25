package dev.marcinromanowski.warden.core;

import java.util.concurrent.TimeUnit;
import java.util.function.LongConsumer;
import java.util.function.LongSupplier;

final class PollBackOff {

  static final long FIRST_NANOS = TimeUnit.MICROSECONDS.toNanos(100);
  static final long LONGEST_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  static final long YOUNG_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

  private final LongSupplier clock;
  private final LongConsumer parker;
  private final long began;
  private long interval = FIRST_NANOS;

  PollBackOff(LongSupplier clock, LongConsumer parker) {
    this.clock = clock;
    this.parker = parker;
    this.began = clock.getAsLong();
  }

  long pause() {
    if (clock.getAsLong() - began >= YOUNG_NANOS) {
      interval = Math.min(interval * 2, LONGEST_NANOS);
    }
    parker.accept(interval);
    return interval;
  }
}
