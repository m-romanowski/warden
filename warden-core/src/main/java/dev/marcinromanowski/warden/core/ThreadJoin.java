package dev.marcinromanowski.warden.core;

import java.time.Duration;

final class ThreadJoin {

  private ThreadJoin() {
  }

  static boolean endedWithinThroughInterrupts(Thread thread, Duration timeout) {
    InterruptRecord interrupts = new InterruptRecord();
    interrupts.takeTheThreadsFlag();
    try {
      long deadline = System.nanoTime() + timeout.toNanos();
      for (long left = timeout.toNanos(); left > 0 && thread.isAlive(); left = deadline - System.nanoTime()) {
        try {
          thread.join(Duration.ofNanos(left));
        } catch (InterruptedException interruption) {
          interrupts.caught(interruption);
        }
      }
    } finally {
      interrupts.restore();
    }
    return !thread.isAlive();
  }
}
