package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.Supplier;

final class BwrapSessions {

  static final Supplier<Optional<String>> REMOVED = Optional::empty;

  private BwrapSessions() {
  }

  static Supplier<Optional<String>> removed(Runnable unload) {
    return () -> {
      unload.run();
      return Optional.empty();
    };
  }

  static BwrapSession nothingAlive(Path root, BwrapSessionLock lock, SandboxTimeouts timeouts, Runnable unload) {
    return nothingAlive(root, lock, timeouts, removed(unload));
  }

  static BwrapSession nothingAlive(Path root, BwrapSessionLock lock, SandboxTimeouts timeouts, Supplier<Optional<String>> unload) {
    return new BwrapSession(root, lock, timeouts, unload, _ -> SandboxEndScanOutcome.empty(), CloseDiagnostics.over(_ -> {}));
  }
}
