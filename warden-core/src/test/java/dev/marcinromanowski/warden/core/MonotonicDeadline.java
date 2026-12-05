package dev.marcinromanowski.warden.core;

import java.time.Duration;

record MonotonicDeadline(long nanos) {

  static MonotonicDeadline after(Duration wait) {
    return new MonotonicDeadline(System.nanoTime() + wait.toNanos());
  }

  boolean ahead() {
    return System.nanoTime() - nanos < 0;
  }

  Duration remaining() {
    return Duration.ofNanos(Math.max(0, nanos - System.nanoTime()));
  }

  MonotonicDeadline earlierOf(MonotonicDeadline other) {
    return nanos - other.nanos <= 0 ? this : other;
  }
}
