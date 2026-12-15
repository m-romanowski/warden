package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.OptionalInt;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

interface BackendExit {

  long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(1);

  long pid();

  default String identity() {
    return "pid=" + pid();
  }

  boolean ended();

  void signal(BackendSignal signal);

  OptionalInt exitStatus();

  Stream<ProcessHandle> descendants();

  default boolean awaitEnded(Duration bound) throws InterruptedException {
    long deadline = System.nanoTime() + bound.toNanos();
    while (!ended()) {
      long left = deadline - System.nanoTime();
      if (left <= 0) {
        return false;
      }
      TimeUnit.NANOSECONDS.sleep(Math.min(left, POLL_NANOS));
    }
    return true;
  }

  default void close() {
  }

  static BackendExit of(Process started) {
    return new ProcessBackendExit(started);
  }
}
