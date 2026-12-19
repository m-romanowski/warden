package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

final class MacOsSessionStore {
  private MacOsSessionStore() {}

  static MacOsSweepOutcome sweep(MacOsSessionRootLock lock, Path parent, MacOsLaunchServices services, SandboxTimeouts timeouts,
      Consumer<String> diagnostics) {
    MacOsSessionRootLock.Held held = lock.held();
    MacOsSessionRootLock.requireHeld(held, parent);
    services.rootSteps()
        .accept(MacOsSessionRootStep.PHASE_ONE);
    MacOsSweepOutcome outcome = new MacOsSweepOutcome(parent);
    List<Path> directories;
    try (var entries = Files.list(parent)) {
      directories = entries.filter(MacOsSessionStore::sessionName)
          .toList();
    } catch (IOException | RuntimeException failure) {
      diagnostics.accept("Cannot enumerate abandoned macOS sessions: " + failure);
      outcome.unlisted(failure);
      return outcome;
    }
    MacOsReclaimBudget budget = new MacOsReclaimBudget(timeouts.abandonedSessionReclaim(), lock.waited(), services.reclaimClock());
    for (Path directory : directories) {
      Optional<BasicFileAttributes> record;
      try {
        record = attributes(directory.resolve(MacOsSessionMetadata.FILE_NAME));
      } catch (IOException unstated) {
        diagnostics.accept("Cannot reclaim macOS session " + directory.getFileName() + ": " + unstated);
        outcome.unread(directory.getFileName()
            .toString(), unstated.toString());
        continue;
      }
      if (record.filter(BasicFileAttributes::isRegularFile)
          .isPresent()) {
        reclaim(held, budget, directory, services, timeouts, diagnostics, outcome);
      } else if (record.isEmpty() && regularFile(directory.resolve(MacOsSessionMetadata.STAGED_FILE_NAME))) {
        MacOsSessionOwner.removeStagedOnly(held, directory, services.directoryAcl(), diagnostics, () -> {}, _ -> {});
      }
    }
    return outcome;
  }

  private static Optional<BasicFileAttributes> attributes(Path record) throws IOException {
    try {
      return Optional.of(Files.readAttributes(record, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS));
    } catch (NoSuchFileException _) {
      return Optional.empty();
    }
  }

  private static boolean sessionName(Path directory) {
    return directory.getFileName()
        .toString()
        .matches("ws-[0-9a-z]{13}");
  }

  private static boolean regularFile(Path path) {
    return Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS);
  }

  private static void reclaim(MacOsSessionRootLock.Held held, MacOsReclaimBudget budget, Path directory,
      MacOsLaunchServices services, SandboxTimeouts timeouts, Consumer<String> diagnostics, MacOsSweepOutcome outcome) {
    String name = directory.getFileName()
        .toString();
    Optional<MacOsSessionOwner> recovered;
    Optional<Duration> bound;
    try {
      if (!present(directory, services.directoryAcl())) {
        return;
      }
      bound = budget.next();
      recovered = MacOsSessionOwner.recover(held, directory, services.directoryAcl(), services.kernelFactory(),
          bound.orElse(timeouts.abandonedSessionReclaim()), diagnostics);
    } catch (IOException | RuntimeException failure) {
      diagnostics.accept("Cannot reclaim macOS session " + name + ": " + failure);
      outcome.unread(name, failure.toString());
      return;
    }
    if (recovered.isPresent()) {
      reclaimRecovered(recovered.orElseThrow(), new MacOsReclaimTurn(budget, bound), directory, services, timeouts, diagnostics,
          outcome);
    }
  }

  private static boolean present(Path directory, DirectoryAcl acl) {
    try {
      LauncherSessionDirectory.verify(directory, acl);
      return true;
    } catch (SandboxEstablishmentException failure) {
      if (failure.getCause() instanceof NoSuchFileException) {
        return false;
      }
      throw failure;
    }
  }

  private static void reclaimRecovered(MacOsSessionOwner owner, MacOsReclaimTurn turn, Path directory,
      MacOsLaunchServices services, SandboxTimeouts timeouts, Consumer<String> diagnostics, MacOsSweepOutcome outcome) {
    String name = directory.getFileName()
        .toString();
    MacOsSessionMetadata read = owner.metadata();
    boolean ended = false;
    try {
      if (turn.budget()
          .waited()) {
        diagnostics.accept("Left abandoned macOS session " + name + " for a launch that takes the session root lock without"
            + " waiting, and keeps its ports from this launch");
      } else if (turn.bound()
          .isEmpty()) {
        diagnostics.accept("Left abandoned macOS session " + name + " for a later launch, because this launch spent its"
            + " abandonedSessionReclaim of " + turn.budget()
            .total() + ", and keeps its ports from this launch");
      } else {
        ended = MacOsSessionTeardown.recovered(owner, directory, timeouts, turn.bound()
                .orElseThrow(), services, diagnostics)
            .runRecovered();
      }
    } catch (RuntimeException failure) {
      diagnostics.accept("Cannot reclaim macOS session " + name + ": " + failure);
    } finally {
      releaseAfterRecovery(owner, name, diagnostics);
      if (!ended) {
        unconfirmed(name, read, outcome);
      }
    }
    if (ended) {
      outcome.disowned(directory);
      diagnostics.accept("Reclaimed abandoned macOS session " + name);
    }
  }

  private static void releaseAfterRecovery(MacOsSessionOwner owner, String name, Consumer<String> diagnostics) {
    try {
      owner.releaseAfterRecovery();
    } catch (RuntimeException failure) {
      diagnostics.accept("Cannot release the lease of macOS session " + name + ": " + failure);
    }
  }

  private static void unconfirmed(String name, MacOsSessionMetadata read, MacOsSweepOutcome outcome) {
    if (read.retired()) {
      return;
    }
    if (read.version() == 1) {
      outcome.unread(name, "its version 1 record names no ports and its end is unconfirmed");
      return;
    }
    outcome.unconfirmed(name, read.ports(), read.portKeeper()
        .map(keeper -> (long) keeper.pid())
        .orElse(-1L));
  }
}
