package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;

final class TestPortKeepers {

  private TestPortKeepers() {
  }

  static MacOsPortKeeper scripted(SandboxTimeouts timeouts, SessionOutbox outbox) {
    ScriptedPortKeeperKernel kernel = ScriptedPortKeeperKernel.mirroringThisJvm();
    return new MacOsPortKeeper(kernel, new PortKeeperWatch(kernel), timeouts, outbox);
  }
}
