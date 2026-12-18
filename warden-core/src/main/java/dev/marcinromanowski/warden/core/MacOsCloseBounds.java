package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;

final class MacOsCloseBounds {

  private static final Duration MONITOR_CONTROL = Duration.ofSeconds(10);
  private static final Duration REAP_FLOOR = Duration.ofSeconds(3);
  private static final Duration PROXY_STOP = SandboxProxyServer.stopBound(SandboxProxyServer.newServer());

  private MacOsCloseBounds() {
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
