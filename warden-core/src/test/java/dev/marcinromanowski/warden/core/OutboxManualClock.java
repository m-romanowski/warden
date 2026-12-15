package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

final class OutboxManualClock implements OutboxClock {

  private final AtomicInteger waits = new AtomicInteger();
  private volatile long now;
  SessionOutbox outbox;

  @Override
  public long nanoTime() {
    return now;
  }

  @Override
  public void await(Object monitor, long deadline) throws InterruptedException {
    if (deadline <= now) {
      return;
    }
    waits.incrementAndGet();
    monitor.wait();
  }

  int waits() {
    return waits.get();
  }

  void awaitWaitsAbove(int before) throws InterruptedException {
    long deadline = System.nanoTime() + OutboxRig.DEADLOCK.toNanos();
    while (waits.get() <= before) {
      if (System.nanoTime() > deadline) {
        throw new IllegalStateException("no thread waited on the outbox again");
      }
      Thread.sleep(1);
    }
  }

  void awaitWaitsAboveOrTheEndOf(int before, Thread thread) throws InterruptedException {
    long deadline = System.nanoTime() + OutboxRig.DEADLOCK.toNanos();
    while (waits.get() <= before && thread.isAlive()) {
      if (System.nanoTime() > deadline) {
        throw new IllegalStateException(thread.getName() + " neither waited on the outbox nor ended");
      }
      Thread.sleep(1);
    }
  }

  void advance(Duration by) {
    now += by.toNanos();
    outbox.nudge();
  }
}
