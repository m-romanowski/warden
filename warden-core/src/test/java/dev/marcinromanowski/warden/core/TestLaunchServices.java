package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.UnaryOperator;

final class TestLaunchServices {

  static final long ENROLLED_ROOT = 42;

  private static Path sessionRoot;

  private TestLaunchServices() {
  }

  static MacOsLaunchServices stubbed() {
    return new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), StubMacOsLaunchAccess::new, Optional.of(sessionRoot()),
        UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted)
        .registry(new MacOsSessionRegistry(new ShutdownHooks(_ -> {}, _ -> {})));
  }

  static synchronized Path sessionRoot() {
    if (sessionRoot == null) {
      try {
        sessionRoot = Files.createTempDirectory("warden-test-sessions")
            .toRealPath();
      } catch (IOException unmade) {
        throw new UncheckedIOException(unmade);
      }
    }
    return sessionRoot;
  }
}
