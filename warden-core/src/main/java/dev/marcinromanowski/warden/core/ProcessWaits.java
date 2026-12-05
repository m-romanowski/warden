package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

final class ProcessWaits {

  private ProcessWaits() {
  }

  static boolean exitedWithinThroughInterrupts(Process process, Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    boolean interrupted = Thread.interrupted();
    boolean exited = false;
    try {
      while (!exited && System.nanoTime() - deadline < 0) {
        try {
          exited = process.waitFor(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (InterruptedException _) {
          interrupted = true;
        }
      }
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
    return exited;
  }
}
