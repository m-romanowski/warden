package dev.marcinromanowski.warden.core;

final class StoppingWith implements MacOsPayloadEnd {

  private final MacOsPayloadEnd delegate;
  private final Runnable during;

  StoppingWith(MacOsPayloadEnd delegate, Runnable during) {
    this.delegate = delegate;
    this.during = during;
  }

  @Override
  public void stop(StopMode mode, long deadlineNanos) {
    during.run();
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
