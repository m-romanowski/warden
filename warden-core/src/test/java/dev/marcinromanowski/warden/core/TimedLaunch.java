package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;

record TimedLaunch(Throwable outcome, Duration took) {

  private static final long UNSET = Long.MIN_VALUE;

  static TimedLaunch of(ThrowingCallable launch) {
    long started = System.nanoTime();
    Throwable outcome = catchThrowable(launch);
    return new TimedLaunch(outcome, Duration.ofNanos(System.nanoTime() - started));
  }

  static TimedLaunch since(AtomicLong startedNanos, ThrowingCallable launch) {
    startedNanos.set(UNSET);
    Throwable outcome = catchThrowable(launch);
    long started = startedNanos.get();
    if (started == UNSET) {
      throw new IllegalStateException("the launch never set its start time", outcome);
    }
    return new TimedLaunch(outcome, Duration.ofNanos(System.nanoTime() - started));
  }
}
