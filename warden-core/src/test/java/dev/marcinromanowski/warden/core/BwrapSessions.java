package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;

final class BwrapSessions {

  private BwrapSessions() {
  }

  static BwrapSession nothingAlive(Path root, BwrapSessionLock lock, SandboxTimeouts timeouts, Runnable unload) {
    return new BwrapSession(root, lock, timeouts, unload, _ -> SandboxEndScanOutcome.empty(), CloseDiagnostics.over(_ -> {}));
  }
}
