package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

final class SecondLoaderSweepMain {

  private SecondLoaderSweepMain() {}

  static void sweep(Path parent, Consumer<String> diagnostics) {
    MacOsSessionStore.sweep(parent, new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(),
        MacOsNativeProcessAccess::open, Optional.of(parent.getParent()), UnaryOperator.identity()), SandboxTimeouts.defaults(),
        diagnostics);
  }
}
