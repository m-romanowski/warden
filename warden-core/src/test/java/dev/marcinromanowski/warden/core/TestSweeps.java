package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;

final class TestSweeps {

  private TestSweeps() {
  }

  static MacOsSweepOutcome sweep(Path parent, MacOsLaunchServices services, SandboxTimeouts timeouts, Consumer<String> diagnostics) {
    MacOsSessionRootLock lock = MacOsSessionRootLock.take(parent, services.directoryAcl(), timeouts.sessionRootWait(), () -> {});
    List<String> lines = new ArrayList<>();
    MacOsSweepOutcome outcome;
    try {
      outcome = MacOsSessionStore.sweep(lock, parent, services, timeouts, lines::add);
    } finally {
      lock.release();
      lines.forEach(diagnostics);
    }
    outcome.deleteDisowned(diagnostics);
    return outcome;
  }

  static List<String> lockless(Path parent, Function<Path, String> leaseByName) {
    try (Stream<Path> entries = Files.list(parent)) {
      return entries.filter(entry -> entry.getFileName()
              .toString()
              .matches("ws-[0-9a-z]{13}") && Files.isRegularFile(entry.resolve(MacOsSessionMetadata.FILE_NAME),
              LinkOption.NOFOLLOW_LINKS))
          .sorted()
          .map(candidate -> candidate.getFileName() + " " + leaseByName.apply(candidate))
          .toList();
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }
}
