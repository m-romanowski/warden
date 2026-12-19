package dev.marcinromanowski.warden.core;

final class ThrowingForceEnd implements MacOsPayloadEnd {

  private final MacOsPayloadEnd delegate;
  private final Runnable forced;
  private final RuntimeException failure;

  ThrowingForceEnd(MacOsPayloadEnd delegate, Runnable forced, RuntimeException failure) {
    this.delegate = delegate;
    this.forced = forced;
    this.failure = failure;
  }

  @Override
  public void stop(StopMode mode, long deadlineNanos) {
    delegate.stop(mode, deadlineNanos);
  }

  @Override
  public EndProof forceEnd(long deadlineNanos) {
    forced.run();
    throw failure;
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
