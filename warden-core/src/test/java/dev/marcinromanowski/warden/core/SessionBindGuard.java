package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import java.util.function.Consumer;

final class SessionBindGuard implements AutoCloseable {

  private final SandboxControlPlaneBindGuard guard;
  private final SessionOutbox outbox;

  private SessionBindGuard(SandboxControlPlaneBindGuard guard, SessionOutbox outbox) {
    this.guard = guard;
    this.outbox = outbox;
  }

  static SessionBindGuard start(Process process, int port, Runnable onViolation, Consumer<String> diagnostics,
      PortListeners listeners, Duration pollInterval, Duration blindLimit) {
    return start(process, port, onViolation, diagnostics, listeners, SandboxTimeouts.defaults()
        .withBindGuardPollInterval(pollInterval)
        .withBindGuardBlindLimit(blindLimit));
  }

  static SessionBindGuard start(Process process, int port, Runnable onViolation, Consumer<String> diagnostics,
      PortListeners listeners, SandboxTimeouts timeouts) {
    return start(process, port, onViolation, diagnostics, listeners, timeouts, GuardSeams.SYSTEM);
  }

  static SessionBindGuard start(Process process, int port, Runnable onViolation, Consumer<String> diagnostics,
      PortListeners listeners, SandboxTimeouts timeouts, GuardSeams seams) {
    SessionOutbox outbox = TestOutboxes.handedOver(diagnostics, timeouts);
    try {
      return new SessionBindGuard(SandboxControlPlaneBindGuard.guarding(process::pid, port, onViolation, outbox.guardSinks(), listeners,
          timeouts, seams), outbox);
    } catch (Throwable refused) {
      outbox.torndown();
      throw refused;
    }
  }

  void closeTheGuardAlone() {
    guard.close();
  }

  @Override
  public void close() {
    outbox.hostCall(() -> {
      try {
        guard.close();
      } finally {
        outbox.torndown();
      }
    });
  }
}
