package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

final class MacOsSessionStore {
  private MacOsSessionStore() {}

  static void sweep(Path parent, MacOsLaunchServices services, SandboxTimeouts timeouts, Consumer<String> diagnostics) {
    sweep(parent, services, timeouts, diagnostics, () -> {});
  }

  static void sweep(Path parent, MacOsLaunchServices services, SandboxTimeouts timeouts, Consumer<String> diagnostics,
      Runnable afterEachRecord) {
    List<Path> candidates;
    try (var entries = Files.list(parent)) {
      candidates = entries.filter(MacOsSessionStore::candidate)
          .toList();
    } catch (IOException failure) {
      diagnostics.accept("Cannot enumerate abandoned macOS sessions: " + failure);
      afterEachRecord.run();
      return;
    }
    for (Path directory : candidates) {
      reclaim(directory, services, timeouts, diagnostics);
      afterEachRecord.run();
    }
  }

  private static boolean candidate(Path directory) {
    return directory.getFileName()
        .toString()
        .matches("ws-[0-9a-z]{13}")
        && Files.isRegularFile(directory.resolve(MacOsSessionMetadata.FILE_NAME), LinkOption.NOFOLLOW_LINKS);
  }

  private static void reclaim(Path directory, MacOsLaunchServices services, SandboxTimeouts timeouts,
      Consumer<String> diagnostics) {
    try {
      LauncherSessionDirectory.verify(directory, services.directoryAcl());
      reclaimVerified(directory, services, timeouts, diagnostics);
    } catch (IOException | RuntimeException failure) {
      diagnostics.accept("Cannot reclaim macOS session " + directory.getFileName() + ": " + failure);
    }
  }

  private static void reclaimVerified(Path directory, MacOsLaunchServices services, SandboxTimeouts timeouts,
      Consumer<String> diagnostics) throws IOException {
    Optional<MacOsSessionOwner> recovered = MacOsSessionOwner.recover(directory, services.directoryAcl(),
        services.kernelFactory(), timeouts.gracefulShutdown(), diagnostics);
    if (recovered.isEmpty()) {
      return;
    }
    MacOsSessionTeardown.recovered(recovered.orElseThrow(), directory, timeouts, services, diagnostics)
        .runRecovered();
    diagnostics.accept("Reclaimed abandoned macOS session " + directory.getFileName());
  }
}
