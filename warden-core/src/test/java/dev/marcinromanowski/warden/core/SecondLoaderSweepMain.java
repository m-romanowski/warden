package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

final class SecondLoaderSweepMain {

  static final String REFUSED = "refused: ";
  private static final Duration ROOT_WAIT = Duration.ofSeconds(1);

  private SecondLoaderSweepMain() {}

  static void sweep(Path parent, Consumer<String> diagnostics) {
    try {
      TestSweeps.sweep(parent, new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(),
          MacOsNativeProcessAccess::open, Optional.of(parent.getParent()), UnaryOperator.identity()), SandboxTimeouts.defaults()
          .withSessionRootWait(ROOT_WAIT), diagnostics);
    } catch (SandboxEstablishmentException refused) {
      diagnostics.accept(REFUSED + refused.getMessage());
    }
  }
}
