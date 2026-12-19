package dev.marcinromanowski.warden.core;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

final class HeldStop implements MacOsPayloadEnd {

  private final MacOsPayloadEnd delegate;
  private final CountDownLatch stopping;
  private final CountDownLatch released;

  HeldStop(MacOsPayloadEnd delegate, CountDownLatch stopping, CountDownLatch released) {
    this.delegate = delegate;
    this.stopping = stopping;
    this.released = released;
  }

  @Override
  public void stop(StopMode mode, long deadlineNanos) {
    stopping.countDown();
    try {
      released.await(5, TimeUnit.SECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
    delegate.stop(mode, deadlineNanos);
  }

  @Override
  public EndProof forceEnd(long deadlineNanos) {
    return delegate.forceEnd(deadlineNanos);
  }

  @Override
  public EndProof confirm(long deadlineNanos) {
    return delegate.confirm(deadlineNanos);
  }

  @Override
  public boolean ended() {
    return delegate.ended();
  }
}
