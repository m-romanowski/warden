package dev.marcinromanowski.warden.core;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

final class ControlPlanePermit {

  private final Semaphore permits;
  private final AtomicBoolean held = new AtomicBoolean();

  ControlPlanePermit(Semaphore permits) {
    this.permits = permits;
  }

  boolean takenWithin(long nanos) throws InterruptedException {
    held.set(permits.tryAcquire(nanos, TimeUnit.NANOSECONDS));
    return held.get();
  }

  void giveBack() {
    if (held.compareAndSet(true, false)) {
      permits.release();
    }
  }
}
