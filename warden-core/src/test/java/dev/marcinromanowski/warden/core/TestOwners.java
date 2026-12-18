package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class TestOwners {

  private TestOwners() {
  }

  static MacOsSessionOwner create(Path directory, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory,
      SandboxTimeouts timeouts, Consumer<String> diagnostics) {
    return create(directory, acl, kernelFactory, timeouts, diagnostics, _ -> {});
  }

  static MacOsSessionOwner create(Path directory, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory,
      SandboxTimeouts timeouts, Consumer<String> diagnostics, Consumer<MacOsSessionCreateStep> afterEachStep) {
    MacOsSessionRootLock lock = MacOsSessionRootLock.take(directory.getParent(), acl, timeouts.sessionRootWait(), () -> {});
    try {
      return MacOsSessionOwner.create(lock.held(), directory, acl, kernelFactory, timeouts, diagnostics, afterEachStep);
    } finally {
      lock.release();
    }
  }

  static Optional<MacOsSessionOwner> recover(Path directory, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory,
      Duration budget, Consumer<String> diagnostics) throws IOException {
    MacOsSessionRootLock lock = MacOsSessionRootLock.take(directory.getParent(), acl, SandboxTimeouts.DEFAULT_SESSION_ROOT_WAIT,
        () -> {});
    try {
      return MacOsSessionOwner.recover(lock.held(), directory, acl, kernelFactory, budget, diagnostics);
    } finally {
      lock.release();
    }
  }
}
