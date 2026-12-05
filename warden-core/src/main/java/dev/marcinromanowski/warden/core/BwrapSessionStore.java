package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;

final class BwrapSessionStore {

  static final Path SESSIONS_DIRECTORY = Path.of("/var/lib/warden/sessions");

  private static final FileAttribute<Set<PosixFilePermission>> OWNER_ONLY =
      PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));

  static final Duration SWEEP_BOUND = Duration.ofSeconds(5);
  static final Duration SWEEP_RETRY_INTERVAL = Duration.ofSeconds(60);

  private static final Set<Path> KEPT_BY_THIS_LOADER = ConcurrentHashMap.newKeySet();
  private static final BwrapSessionSweeps SWEEPS = new BwrapSessionSweeps(SWEEP_RETRY_INTERVAL, BwrapSessionStore::sweep);

  private BwrapSessionStore() {
  }

  static BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    SWEEPS.onOpen(diagnostics, sudo);
    Path root = SESSIONS_DIRECTORY.resolve(sessionId);
    return openAt(root, lock -> new BwrapSession(root, lock, timeouts, diagnostics, sudo));
  }

  static BwrapSession openAt(Path root, Function<BwrapSessionLock, BwrapSession> sessionHolding) {
    return openAt(root, sessionHolding, SandboxSessionDirectories::deleteQuietly);
  }

  static BwrapSession openAt(Path root, Function<BwrapSessionLock, BwrapSession> sessionHolding, Consumer<Path> removal) {
    BwrapSessionLock lock = acquireLock(root);
    try {
      BwrapSession session = sessionHolding.apply(lock);
      createOwnerOnlyDirectory(root);
      createOwnerOnlyDirectory(session.sessionDirectory());
      createOwnerOnlyDirectory(session.toolsDirectory());
      return session;
    } catch (IOException | RuntimeException e) {
      SandboxEstablishmentException creationFailure =
          new SandboxEstablishmentException("Failed to create sandbox session directory " + root, e);
      LaunchCleanup.releaseOnto(creationFailure, () -> removal.accept(root), lock::close);
      throw creationFailure;
    } catch (Error creationFailure) {
      LaunchCleanup.releaseOnto(creationFailure, () -> removal.accept(root), lock::close);
      throw creationFailure;
    }
  }

  private static void createOwnerOnlyDirectory(Path directory) throws IOException {
    Files.createDirectory(directory, OWNER_ONLY);
  }

  static void abandon(BwrapSession session) {
    session.lock()
        .close();
  }

  static void sweep(Consumer<String> diagnostics, Path sudo) {
    long deadline = System.nanoTime() + SWEEP_BOUND.toNanos();
    sweep(SESSIONS_DIRECTORY, (root, lock) -> new BwrapSession(root, lock, SandboxTimeouts.defaults(), diagnostics, sudo,
        () -> sweepDeadlineMillis(deadline, System.nanoTime())), diagnostics);
  }

  static void sweep(
      Path sessionsDirectory,
      BiFunction<Path, BwrapSessionLock, BwrapSession> sessionHolding,
      Consumer<String> diagnostics
  ) {
    sweep(sessionsDirectory, sessionHolding, diagnostics, SWEEP_BOUND, KEPT_BY_THIS_LOADER);
  }

  static void sweep(
      Path sessionsDirectory,
      BiFunction<Path, BwrapSessionLock, BwrapSession> sessionHolding,
      Consumer<String> diagnostics,
      Duration bound,
      Set<Path> kept
  ) {
    if (!Files.isDirectory(sessionsDirectory)) {
      return;
    }
    CarriedDiagnostics reports = new CarriedDiagnostics(diagnostics);
    List<Path> abandoned;
    try (Stream<Path> entries = Files.list(sessionsDirectory)) {
      abandoned = entries.filter(entry -> AppArmorSessionProfileNames.isSessionId(entry.getFileName()
              .toString()))
          .sorted(Comparator.comparing(kept::contains))
          .toList();
    } catch (IOException | RuntimeException e) {
      reports.accept("could not sweep abandoned sandbox sessions: " + e);
      LaunchCleanup.throwIfPresent(reports.failure());
      return;
    }
    Throwable firstError = null;
    long deadline = System.nanoTime() + bound.toNanos();
    for (int reached = 0; reached < abandoned.size(); reached++) {
      if (System.nanoTime() - deadline >= 0) {
        reports.accept("sweep of abandoned sandbox sessions stopped at its bound of " + bound.toMillis() + " ms, with "
            + (abandoned.size() - reached) + " sessions left for a later open.");
        break;
      }
      Path entry = abandoned.get(reached);
      try {
        reclaim(entry, sessionHolding, reports, kept);
      } catch (Throwable reclaimFailure) {
        firstError = LaunchCleanup.carried(firstError, reclaimFailure);
      }
    }
    LaunchCleanup.throwIfPresent(LaunchCleanup.carried(firstError, reports.failure()));
  }

  static long sweepDeadlineMillis(long deadline, long now) {
    return AppArmorSessionPolicy.clampedDeadlineMillis(Duration.ofNanos(deadline - now));
  }

  private static void reclaim(
      Path root,
      BiFunction<Path, BwrapSessionLock, BwrapSession> sessionHolding,
      CarriedDiagnostics reports,
      Set<Path> kept
  ) {
    Optional<BwrapSessionLock> held;
    try {
      held = BwrapSessionLock.tryAcquire(root);
    } catch (IOException | RuntimeException e) {
      reports.accept("could not lock abandoned sandbox session " + root.getFileName() + ": " + e);
      return;
    }
    if (held.isEmpty()) {
      return;
    }
    if (!Files.isDirectory(root)) {
      held.get()
          .close();
      return;
    }
    try {
      BwrapSession session = heldSession(root, held.get(), sessionHolding);
      Optional<String> notEmpty = session.release();
      if (notEmpty.isPresent()) {
        kept.add(root);
      } else {
        kept.remove(root);
      }
      reports.accept(notEmpty.map(session::keptReport)
          .orElse("reclaimed abandoned sandbox session " + root.getFileName()));
    } catch (RuntimeException e) {
      reports.accept("could not reclaim abandoned sandbox session " + root.getFileName() + ": " + e);
    }
  }

  private static BwrapSession heldSession(
      Path root,
      BwrapSessionLock lock,
      BiFunction<Path, BwrapSessionLock, BwrapSession> sessionHolding
  ) {
    try {
      return sessionHolding.apply(root, lock);
    } catch (Throwable holdingFailure) {
      LaunchCleanup.releaseOnto(holdingFailure, lock::close);
      throw holdingFailure;
    }
  }

  private static BwrapSessionLock acquireLock(Path root) {
    try {
      return BwrapSessionLock.tryAcquire(root)
          .orElseThrow(() -> new IOException("session " + root.getFileName() + " is already locked"));
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to lock sandbox session " + root.getFileName(), e);
    }
  }
}
