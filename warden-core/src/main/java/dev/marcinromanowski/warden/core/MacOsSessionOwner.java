package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class MacOsSessionOwner {
  static final Duration REAP_FLOOR = Duration.ofSeconds(3);
  private final Supplier<MacOsProcessAccess> kernelFactory;
  private final Duration budget;
  private final Consumer<String> diagnostics;
  private final Map<Integer, MacOsProcessSnapshot> verified = new LinkedHashMap<>();
  private MacOsProcessAccess kernel;
  private MacOsSessionMetadata metadata;
  private final boolean recovered;
  private MacOsSessionLease lease;
  private boolean enrollmentClosed;

  private MacOsSessionOwner(MacOsSessionMetadata metadata, MacOsSessionLease lease, boolean recovered,
      Supplier<MacOsProcessAccess> kernelFactory, Duration budget, Consumer<String> diagnostics) {
    this.metadata = metadata;
    this.lease = lease;
    this.recovered = recovered;
    this.kernelFactory = kernelFactory;
    this.budget = budget.compareTo(REAP_FLOOR) < 0 ? REAP_FLOOR : budget;
    this.diagnostics = diagnostics;
  }

  static void removeStagedOnly(MacOsSessionRootLock.Held held, Path directory, DirectoryAcl acl, Consumer<String> diagnostics,
      Runnable afterTheOpen, Consumer<Path> beforeEachDelete) {
    MacOsSessionRootLock.requireHeld(held, directory.getParent());
    String name = directory.getFileName()
        .toString();
    MacOsSessionLease lease;
    try {
      switch (MacOsSessionLease.acquire(directory, MacOsSessionMetadata.STAGED_FILE_NAME, CurrentPlatform.current(), afterTheOpen)) {
        case MacOsSessionLease.Gone _ -> {
          return;
        }
        case MacOsSessionLease.Busy _ -> {
          diagnostics.accept("Kept macOS session " + name + ", whose staged record a process outside the session root lock holds");
          return;
        }
        case MacOsSessionLease.Acquired acquired -> lease = acquired.lease();
      }
    } catch (IOException | RuntimeException failure) {
      diagnostics.accept("Cannot remove the staged macOS session " + name + ": " + failure);
      return;
    }
    try {
      if (!lease.stillNamed() || !MacOsSessionFile.absent(directory.resolve(MacOsSessionMetadata.FILE_NAME))) {
        diagnostics.accept("Kept macOS session " + name + ", whose staged record was replaced or published after it was opened");
        return;
      }
      LauncherSessionDirectory.verify(directory, acl);
      SessionSocketDirectory.deleteAbandoned(directory, beforeEachDelete);
      diagnostics.accept("Removed the staged macOS session " + name + ", which its creator left before publishing it");
    } catch (IOException | RuntimeException failure) {
      diagnostics.accept("Cannot remove the staged macOS session " + name + ": " + failure);
    } finally {
      lease.release();
    }
  }

  static MacOsSessionOwner create(MacOsSessionRootLock.Held root, Path directory, DirectoryAcl acl,
      Supplier<MacOsProcessAccess> kernelFactory, SandboxTimeouts timeouts, Consumer<String> diagnostics) {
    return create(root, directory, acl, kernelFactory, timeouts, diagnostics, _ -> {});
  }

  static MacOsSessionOwner create(MacOsSessionRootLock.Held root, Path directory, DirectoryAcl acl,
      Supplier<MacOsProcessAccess> kernelFactory, SandboxTimeouts timeouts, Consumer<String> diagnostics,
      Consumer<MacOsSessionCreateStep> afterEachStep) {
    MacOsSessionRootLock.requireHeld(root, directory.getParent());
    MacOsSessionBounds bounds = MacOsSessionBounds.of(timeouts);
    MacOsSessionLease held = null;
    try {
      Path control = Files.createDirectory(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY),
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
      acl.removeInherited(control);
      LauncherSessionDirectory.verify(control, acl);
      final Path staged = MacOsSessionFile.create(directory.resolve(MacOsSessionMetadata.STAGED_FILE_NAME));
      afterEachStep.accept(MacOsSessionCreateStep.STAGED);
      held = switch (MacOsSessionLease.acquire(directory, MacOsSessionMetadata.STAGED_FILE_NAME, CurrentPlatform.current(),
          () -> {})) {
        case MacOsSessionLease.Acquired acquired -> acquired.lease();
        case MacOsSessionLease.Busy _ -> throw new IOException("New session ownership lock is busy");
        case MacOsSessionLease.Gone _ -> throw new IOException("New session ownership record is gone");
      };
      afterEachStep.accept(MacOsSessionCreateStep.LOCKED);
      MacOsSessionMetadata metadata = MacOsSessionMetadata.create(directory, staged, acl, bounds,
          () -> afterEachStep.accept(MacOsSessionCreateStep.MARKED));
      afterEachStep.accept(MacOsSessionCreateStep.VERIFIED);
      MacOsSessionLease locked = held;
      LaunchInterrupts.apartFromInterrupts(() -> {
        metadata.write(locked);
        return null;
      });
      afterEachStep.accept(MacOsSessionCreateStep.WRITTEN);
      afterEachStep.accept(MacOsSessionCreateStep.RENAMING);
      held.publishAs(MacOsSessionMetadata.FILE_NAME, () -> afterEachStep.accept(MacOsSessionCreateStep.RENAMED));
      return new MacOsSessionOwner(metadata, held, false, kernelFactory, bounds.reap(), diagnostics);
    } catch (IOException failure) {
      releaseFailedCreation(held, failure);
      throw new SandboxEstablishmentException("Cannot establish macOS session ownership", failure);
    } catch (RuntimeException | Error failure) {
      releaseFailedCreation(held, failure);
      throw failure;
    }
  }

  private static void releaseFailedCreation(MacOsSessionLease held, Throwable failure) {
    if (held != null) {
      ResourceCleanup.afterFailure(failure, held::release);
    }
  }

  static Optional<MacOsSessionOwner> recover(MacOsSessionRootLock.Held root, Path directory, DirectoryAcl acl,
      Supplier<MacOsProcessAccess> kernelFactory, Duration budget, Consumer<String> diagnostics) throws IOException {
    MacOsSessionRootLock.requireHeld(root, directory.getParent());
    return switch (MacOsSessionLease.acquire(directory)) {
      case MacOsSessionLease.Gone _, MacOsSessionLease.Busy _ -> Optional.empty();
      case MacOsSessionLease.Acquired acquired -> Optional.of(recovered(directory, acquired.lease(), acl, kernelFactory, budget,
          diagnostics));
    };
  }

  private static MacOsSessionOwner recovered(Path directory, MacOsSessionLease lease, DirectoryAcl acl,
      Supplier<MacOsProcessAccess> kernelFactory, Duration budget, Consumer<String> diagnostics) throws IOException {
    try {
      MacOsSessionMetadata metadata = LaunchInterrupts.apartFromInterrupts(() -> MacOsSessionMetadata.read(directory, lease, acl));
      return new MacOsSessionOwner(metadata, lease, true, kernelFactory, budget, diagnostics);
    } catch (IOException | RuntimeException | Error failure) {
      ResourceCleanup.afterFailure(failure, lease::release);
      throw failure;
    }
  }

  synchronized String clauses() {
    return metadata.clauses();
  }

  synchronized void profileWritten(Path profile) {
    metadata = metadata.withProfile(profile);
    persist();
  }

  synchronized void withPorts(MacOsSessionPorts ports) {
    metadata = metadata.withPorts(ports);
    persist();
  }

  synchronized void withPortKeeper(MacOsPortKeeperRecord keeper) {
    metadata = metadata.withPortKeeper(keeper);
    persist();
  }

  synchronized MacOsSessionMetadata metadata() {
    return metadata;
  }

  synchronized void enroll(long pid) {
    if (enrollmentClosed) {
      throw new SandboxEstablishmentException("macOS session enrollment is closed, its end was already confirmed");
    }
    if (metadata.root()
        .isPresent()) {
      throw new SandboxEstablishmentException("macOS monitor reported duplicate root enrollment");
    }
    MacOsProcessAccess access = kernel();
    MacOsProcessSnapshot root = access.identity(Math.toIntExact(pid));
    MacOsProcessSnapshot observer = access.identity(Math.toIntExact(ProcessHandle.current()
        .pid()));
    if (root == null || observer == null || root.uid() != observer.uid()
        || Long.compareUnsigned(root.uniqueId(), observer.uniqueId()) <= 0) {
      throw new SandboxEstablishmentException("macOS monitor root has no verified birth after its launcher");
    }
    metadata = metadata.withRoot(new MacOsSessionRoot(root.pid(), root.uid(), root.uniqueId(), access.bootSession()));
    persist();
  }

  synchronized void requireEnrolled() {
    if (metadata.root()
        .isEmpty()) {
      throw new SandboxEstablishmentException("macOS monitor omitted session ownership enrollment before exec");
    }
  }

  synchronized MacOsReapOutcome reapConfirmed(long deadlineNanos) {
    enrollmentClosed = true;
    if (metadata.retired() || metadata.root()
        .isEmpty()) {
      return new ReapEnded(SandboxEndScanOutcome.notRun(), new MacOsSessionReapResult(0, 0, 0));
    }
    MacOsProcessAccess access;
    try {
      access = kernel();
    } catch (RuntimeException unopened) {
      return new ReapUnreadable(SandboxEndScanOutcome.unreadable("Cannot open the macOS process table: " + unopened.getMessage(),
          unopened), List.of(), unopened);
    }
    Optional<Throwable> markers = markersChanged();
    if (markers.isPresent()) {
      return new ReapUnreadable(SandboxEndScanOutcome.notRun(), List.of(), markers.orElseThrow());
    }
    MacOsReapOutcome outcome = new MacOsSessionReaper(access, metadata.root()
        .orElseThrow(), metadata.signature(), reapBudget(deadlineNanos), verified)
        .run();
    if (!(outcome instanceof ReapEnded ended)) {
      return outcome;
    }
    markers = markersChanged();
    if (markers.isPresent()) {
      return new ReapUnreadable(SandboxEndScanOutcome.notRun(), List.of(), markers.orElseThrow());
    }
    diagnostics.accept("macOS session cleanup scans=" + ended.counts()
        .scans() + " killed=" + ended.counts()
        .killed() + " identity-mismatches=" + ended.counts()
        .mismatches() + " signature-recoveries=" + ended.counts()
        .signatureRecoveries());
    return outcome;
  }

  static void retire(EndConfirmed proof) {
    Objects.requireNonNull(proof, "proof")
        .target()
        .owner()
        .retireOwn();
  }

  private synchronized void retireOwn() {
    if (metadata.retired()) {
      return;
    }
    MacOsSessionMetadata retired = metadata.asRetired();
    persisting(retired);
    metadata = retired;
  }

  private Optional<Throwable> markersChanged() {
    try {
      metadata.verifyMarkers();
      return Optional.empty();
    } catch (IOException | RuntimeException failure) {
      return Optional.of(failure);
    }
  }

  private Duration reapBudget(long deadlineNanos) {
    long left = deadlineNanos - System.nanoTime();
    Duration bound = left < budget.toNanos() ? Duration.ofNanos(Math.max(left, 0)) : budget;
    return bound.compareTo(REAP_FLOOR) < 0 ? REAP_FLOOR : bound;
  }

  synchronized boolean ownershipFile(Path path) {
    return metadata.ownershipFile(path);
  }

  synchronized void removeOwnershipFiles() {
    try {
      for (Path path : metadata.signature()
          .paths()) {
        Files.deleteIfExists(path);
      }
      Files.deleteIfExists(metadata.directory()
          .resolve(MacOsSessionMetadata.FILE_NAME));
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot remove retired macOS session ownership files", failure);
    }
  }

  static void releaseLease(MacOsSessionTeardown.AllStepsHeld proof) {
    Objects.requireNonNull(proof, "proof")
        .target()
        .owner()
        .releaseOwnLease();
  }

  static void releaseRecovered(MacOsSessionTeardown.GaveUp proof) {
    Objects.requireNonNull(proof, "proof")
        .target()
        .owner()
        .releaseOwnLease();
  }

  synchronized void releaseAfterRecovery() {
    if (!recovered) {
      throw new IllegalStateException("only a recovered macOS session's lease is released after its recovery");
    }
    releaseOwnLease();
  }

  private synchronized void releaseOwnLease() {
    MacOsSessionLease held = lease;
    lease = null;
    if (held != null) {
      held.release();
    }
  }

  synchronized void removeProfile() {
    deleteProfile();
  }

  private MacOsProcessAccess kernel() {
    if (kernel == null) {
      kernel = kernelFactory.get();
    }
    return kernel;
  }

  private void persist() {
    persisting(metadata);
  }

  private void persisting(MacOsSessionMetadata written) {
    try {
      LaunchInterrupts.apartFromInterrupts(() -> {
        written.write(lease);
        return null;
      });
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Cannot persist macOS session ownership", failure);
    }
  }

  private void deleteProfile() {
    if (metadata.profile()
        .isEmpty()) {
      return;
    }
    Path path = metadata.profile()
        .orElseThrow();
    try {
      if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
        MacOsSessionFile.verifyAttributes(path, false);
        Files.delete(path);
      }
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot remove owned macOS session profile", failure);
    }
  }
}
