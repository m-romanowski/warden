package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.Optional;
import java.util.function.LongSupplier;

final class MacOsReclaimBudget {

  private final Duration total;
  private final boolean waited;
  private final LongSupplier clock;
  private long deadlineNanos;
  private boolean started;

  MacOsReclaimBudget(Duration total, boolean waited, LongSupplier clock) {
    this.total = Preconditions.nonNull(total, "total");
    this.waited = waited;
    this.clock = Preconditions.nonNull(clock, "clock");
  }

  Duration total() {
    return total;
  }

  boolean waited() {
    return waited;
  }

  Optional<Duration> next() {
    long now = clock.getAsLong();
    if (!started) {
      started = true;
      deadlineNanos = now + total.toNanos();
      return Optional.of(total);
    }
    long left = deadlineNanos - now;
    return left > 0 ? Optional.of(Duration.ofNanos(left)) : Optional.empty();
  }
}
