package dev.marcinromanowski.warden.core;

import java.time.Duration;

interface GuardClock {

  GuardClock SYSTEM = System::nanoTime;

  long nanoTime();

  default Duration left(long deadlineNanos) {
    return Duration.ofNanos(Math.max(0, deadlineNanos - nanoTime()));
  }
}
