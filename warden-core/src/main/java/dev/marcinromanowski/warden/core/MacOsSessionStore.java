package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class MacOsSessionStore {
  private MacOsSessionStore() {}

  static void sweep(Path parent, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory, Duration budget,
      Consumer<String> diagnostics) {
    sweep(parent, acl, kernelFactory, budget, diagnostics, () -> {});
  }

  static void sweep(Path parent, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory, Duration budget,
      Consumer<String> diagnostics, Runnable afterEachRecord) {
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
      reclaim(directory, acl, kernelFactory, budget, diagnostics);
      afterEachRecord.run();
    }
  }

  private static boolean candidate(Path directory) {
    return directory.getFileName()
        .toString()
        .matches("ws-[0-9a-z]{13}")
        && Files.isRegularFile(directory.resolve(MacOsSessionMetadata.FILE_NAME), LinkOption.NOFOLLOW_LINKS);
  }

  private static void reclaim(Path directory, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory, Duration budget,
      Consumer<String> diagnostics) {
    try {
      LauncherSessionDirectory.verify(directory, acl);
      reclaimVerified(directory, acl, kernelFactory, budget, diagnostics);
    } catch (IOException | RuntimeException failure) {
      diagnostics.accept("Cannot reclaim macOS session " + directory.getFileName() + ": " + failure);
    }
  }

  private static void reclaimVerified(Path directory, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory,
      Duration budget, Consumer<String> diagnostics) throws IOException {
    var acquired = MacOsSessionLease.acquire(directory);
    if (acquired.isEmpty()) {
      return;
    }
    MacOsSessionLease lease = acquired.orElseThrow();
    try {
      MacOsSessionMetadata metadata = LaunchInterrupts.apartFromInterrupts(() -> MacOsSessionMetadata.read(directory, lease, acl));
      MacOsSessionOwner owner = MacOsSessionOwner.recover(metadata, lease, kernelFactory, budget, diagnostics);
      SessionSocketDirectory.recover(directory, owner)
          .close();
      diagnostics.accept("Reclaimed abandoned macOS session " + directory.getFileName());
    } catch (IOException | RuntimeException | Error failure) {
      ResourceCleanup.afterFailure(failure, lease::close);
      throw failure;
    }
  }
}
