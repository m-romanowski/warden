package dev.marcinromanowski.warden.core;

import java.util.concurrent.TimeUnit;

record ClientUpload(boolean chunked, int bytes, int runs, long budgetMillis) {

  boolean continues(int run, long startNanos) {
    return run < runs
        && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) < budgetMillis
        && !Thread.currentThread()
        .isInterrupted();
  }
}
