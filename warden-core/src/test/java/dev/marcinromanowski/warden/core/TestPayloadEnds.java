package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

final class TestPayloadEnds implements MacOsPayloadEnd {

  private final MacOsPayloadEnd delegate;
  private final BooleanSupplier running;

  private TestPayloadEnds(MacOsPayloadEnd delegate, BooleanSupplier running) {
    this.delegate = delegate;
    this.running = running;
  }

  static MacOsPayloadEnd unconfirmedWhileRunning(MacOsPayloadEnd delegate) {
    return new TestPayloadEnds(delegate, () -> !delegate.ended());
  }

  static MacOsPayloadEnd unconfirmedWhile(MacOsPayloadEnd delegate, BooleanSupplier running) {
    return new TestPayloadEnds(delegate, running);
  }

  static MacOsPayloadEnd unconfirmedFor(MacOsPayloadEnd delegate, int calls) {
    AtomicInteger left = new AtomicInteger(calls);
    return new TestPayloadEnds(delegate, () -> left.getAndDecrement() > 0);
  }

  static MacOsLaunchServices servicesUnconfirmedWhileRunning() {
    return TestLaunchServices.stubbed()
        .payloadEnds(TestPayloadEnds::unconfirmedWhileRunning);
  }

  @Override
  public void stop(StopMode mode, long deadlineNanos) {
    delegate.stop(mode, deadlineNanos);
  }

  @Override
  public EndProof forceEnd(long deadlineNanos) {
    delegate.stop(StopMode.FORCED, deadlineNanos);
    return running.getAsBoolean() ? unconfirmed() : delegate.forceEnd(deadlineNanos);
  }

  @Override
  public EndProof confirm(long deadlineNanos) {
    return running.getAsBoolean() ? unconfirmed() : delegate.confirm(deadlineNanos);
  }

  @Override
  public boolean ended() {
    return delegate.ended();
  }

  private static EndUnconfirmed unconfirmed() {
    return new EndUnconfirmed(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, SandboxEndScanOutcome.notRun(), List.of(),
        Optional.empty());
  }
}
