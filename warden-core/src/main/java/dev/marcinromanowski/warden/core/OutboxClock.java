package dev.marcinromanowski.warden.core;

import java.util.concurrent.TimeUnit;

interface OutboxClock {

  long NO_DEADLINE = Long.MAX_VALUE;

  OutboxClock SYSTEM = new OutboxClock() {
    @Override
    public long nanoTime() {
      return System.nanoTime();
    }

    @Override
    public void await(Object monitor, long deadline) throws InterruptedException {
      if (deadline == NO_DEADLINE) {
        monitor.wait();
        return;
      }
      TimeUnit.NANOSECONDS.timedWait(monitor, Math.max(1, deadline - System.nanoTime()));
    }
  };

  long nanoTime();

  void await(Object monitor, long deadline) throws InterruptedException;
}
