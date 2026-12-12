package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;

record MacOsSessionBounds(Duration reap, Duration gracefulClose, Duration hookClose) {

  static MacOsSessionBounds of(SandboxTimeouts timeouts) {
    return new MacOsSessionBounds(ControlPlanePortWait.reap(timeouts), ControlPlanePortWait.gracefulClose(timeouts),
        ControlPlanePortWait.hookClose(timeouts));
  }
}
