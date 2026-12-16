package dev.marcinromanowski.warden.core;

final class FailingStop implements MacOsPayloadEnd {

  private final MacOsPayloadEnd delegate;

  FailingStop(MacOsPayloadEnd delegate) {
    this.delegate = delegate;
  }

  @Override
  public void stop(StopMode mode, long deadlineNanos) {
    throw new IllegalStateException("the stop always fails");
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
