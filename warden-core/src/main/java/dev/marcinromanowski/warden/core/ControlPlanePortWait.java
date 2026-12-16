package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;

final class ControlPlanePortWait {

  static final Duration DERIVED_FLOOR = Duration.ofSeconds(60);
  static final Duration MONITOR_CONTROL = Duration.ofSeconds(10);
  static final Duration SETTLE_MARGIN = Duration.ofSeconds(2);
  private static final Duration REAP_FLOOR = Duration.ofSeconds(3);
  private static final Duration PROXY_STOP = SandboxProxyServer.stopBound(SandboxProxyServer.newServer());

  private ControlPlanePortWait() {
  }

  static Duration effective(SandboxTimeouts timeouts) {
    return timeouts.controlPlanePortWait()
        .orElseGet(() -> derived(timeouts));
  }

  static Duration derived(SandboxTimeouts timeouts) {
    Duration ownClose = longer(gracefulClose(timeouts), hookClose(timeouts));
    return longer(DERIVED_FLOOR, sum(ownClose, SETTLE_MARGIN));
  }

  static Duration gracefulClose(SandboxTimeouts timeouts) {
    Duration bindGuard = timeouts.effectiveBindGuardCloseWait();
    Duration grace = timeouts.gracefulShutdown();
    return sum(bindGuard, grace, grace, MONITOR_CONTROL, PROXY_STOP, reap(timeouts), timeouts.portKeeperRelease(),
        bindGuard);
  }

  static Duration forcedClose(SandboxTimeouts timeouts) {
    Duration bindGuard = timeouts.effectiveBindGuardCloseWait();
    return sum(bindGuard, timeouts.gracefulShutdown(), MONITOR_CONTROL, PROXY_STOP, reap(timeouts),
        timeouts.portKeeperRelease(), bindGuard);
  }

  static Duration hookClose(SandboxTimeouts timeouts) {
    return timeouts.shutdownWait();
  }

  static Duration reap(SandboxTimeouts timeouts) {
    return longer(REAP_FLOOR, timeouts.gracefulShutdown());
  }

  static Duration proxyStop() {
    return PROXY_STOP;
  }

  private static Duration sum(Duration... parts) {
    Duration total = Duration.ZERO;
    for (Duration part : parts) {
      if (part.compareTo(SandboxTimeouts.MAXIMUM.minus(total)) >= 0) {
        return SandboxTimeouts.MAXIMUM;
      }
      total = total.plus(part);
    }
    return total;
  }

  private static Duration longer(Duration first, Duration second) {
    return first.compareTo(second) >= 0 ? first : second;
  }
}
