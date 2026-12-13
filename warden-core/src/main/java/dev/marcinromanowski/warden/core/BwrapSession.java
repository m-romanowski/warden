package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

record BwrapSession(
    Path root,
    BwrapSessionLock lock,
    SandboxTimeouts timeouts,
    Supplier<Optional<String>> unload,
    SessionScan scan,
    CloseDiagnostics diagnostics
) implements AutoCloseable {

  private static final String SESSION_SUBDIRECTORY = "session";
  private static final String TOOLS_SUBDIRECTORY = "tools";

  BwrapSession(Path root, BwrapSessionLock lock, SandboxTimeouts timeouts, Consumer<String> diagnostics, Path sudo) {
    this(root, lock, timeouts, diagnostics, sudo, () -> AppArmorSessionPolicy.helperDeadlineMillis(timeouts));
  }

  BwrapSession(Path root, BwrapSessionLock lock, SandboxTimeouts timeouts, Consumer<String> diagnostics, Path sudo,
      LongSupplier deadlineMillis) {
    this(root, lock, timeouts, () -> AppArmorSessionPolicy.unload(
        root.getFileName()
            .toString(),
        timeouts,
        deadlineMillis.getAsLong(),
        sudo
    ), SessionProcesses.onThisHost(), CloseDiagnostics.over(diagnostics));
  }

  Path sessionDirectory() {
    return root.resolve(SESSION_SUBDIRECTORY);
  }

  Path toolsDirectory() {
    return root.resolve(TOOLS_SUBDIRECTORY);
  }

  @Override
  public void close() {
    close(outcome -> {});
  }

  void close(Consumer<SandboxEndScanOutcome> recorded) {
    close(recorded, Optional.empty());
  }

  void close(Consumer<SandboxEndScanOutcome> recorded, Optional<String> keptThoughEmpty) {
    release(recorded, keptThoughEmpty)
        .ifPresent(why -> diagnostics.accept(keptReport(why)));
  }

  Optional<String> release() {
    return release(outcome -> {});
  }

  Optional<String> release(Consumer<SandboxEndScanOutcome> recorded) {
    return release(recorded, Optional.empty());
  }

  private Optional<String> release(Consumer<SandboxEndScanOutcome> recorded, Optional<String> keptThoughEmpty) {
    SandboxEndScanOutcome outcome;
    try {
      outcome = scan.scan(String.valueOf(root.getFileName()));
    } catch (RuntimeException scanFailure) {
      outcome = SandboxEndScanOutcome.unreadable("the scan threw " + scanFailure, scanFailure);
    } catch (Error scanError) {
      LaunchCleanup.releaseOnto(scanError, () -> recorded.accept(SandboxEndScanOutcome.unreadable("the scan threw " + scanError,
          scanError)), lock::close);
      throw scanError;
    }
    recorded.accept(outcome);
    if (outcome.kind() != SandboxEndScanKind.EMPTY) {
      lock.close();
      return Optional.of(outcome.reason());
    }
    if (keptThoughEmpty.isPresent()) {
      lock.close();
      return keptThoughEmpty;
    }
    Optional<String> keptByTheHelper;
    try {
      keptByTheHelper = unload.get();
    } catch (RuntimeException | Error unloadFailure) {
      LaunchCleanup.releaseOnto(unloadFailure, lock::close);
      throw unloadFailure;
    }
    if (keptByTheHelper.isPresent()) {
      lock.close();
      return keptByTheHelper;
    }
    LaunchCleanup.runEach(() -> SandboxSessionDirectories.deleteQuietly(root), lock::close);
    return Optional.empty();
  }

  static SandboxEndScanOutcome scanOf(SessionScan scan, String sessionId) {
    try {
      return scan.scan(sessionId);
    } catch (RuntimeException scanFailure) {
      return SandboxEndScanOutcome.unreadable("the scan threw " + scanFailure);
    }
  }

  String keptReport(String why) {
    return "kept sandbox session " + root.getFileName() + ": its profile stays loaded and its directory stays, because " + why
        + ". A later open retries it.";
  }
}
