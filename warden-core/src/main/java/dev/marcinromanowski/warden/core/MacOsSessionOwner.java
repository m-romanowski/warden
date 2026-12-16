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
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class MacOsSessionOwner {
  private static final Duration REAP_FLOOR = Duration.ofSeconds(3);
  private final Supplier<MacOsProcessAccess> kernelFactory;
  private final Duration budget;
  private final Consumer<String> diagnostics;
  private MacOsProcessAccess kernel;
  private MacOsSessionMetadata metadata;
  private MacOsSessionLease lease;
  private boolean enrollmentClosed;

  private MacOsSessionOwner(MacOsSessionMetadata metadata, MacOsSessionLease lease,
      Supplier<MacOsProcessAccess> kernelFactory, Duration budget, Consumer<String> diagnostics) {
    this.metadata = metadata;
    this.lease = lease;
    this.kernelFactory = kernelFactory;
    this.budget = budget.compareTo(REAP_FLOOR) < 0 ? REAP_FLOOR : budget;
    this.diagnostics = diagnostics;
  }

  static MacOsSessionOwner create(Path directory, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory,
      SandboxTimeouts timeouts, Consumer<String> diagnostics) {
    MacOsSessionBounds bounds = MacOsSessionBounds.of(timeouts);
    MacOsSessionLease held = null;
    try {
      Path control = Files.createDirectory(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY),
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
      acl.removeInherited(control);
      LauncherSessionDirectory.verify(control, acl);
      MacOsSessionFile.create(directory.resolve(MacOsSessionMetadata.FILE_NAME));
      held = MacOsSessionLease.acquire(directory)
          .orElseThrow(() -> new IOException("New session ownership lock is busy"));
      MacOsSessionMetadata metadata = MacOsSessionMetadata.create(directory, acl, bounds);
      MacOsSessionLease locked = held;
      LaunchInterrupts.apartFromInterrupts(() -> {
        metadata.write(locked);
        return null;
      });
      return new MacOsSessionOwner(metadata, held, kernelFactory, bounds.reap(), diagnostics);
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

  static Optional<MacOsSessionOwner> recover(Path directory, DirectoryAcl acl, Supplier<MacOsProcessAccess> kernelFactory,
      Duration budget, Consumer<String> diagnostics) throws IOException {
    Optional<MacOsSessionLease> acquired = MacOsSessionLease.acquire(directory);
    if (acquired.isEmpty()) {
      return Optional.empty();
    }
    MacOsSessionLease lease = acquired.orElseThrow();
    try {
      MacOsSessionMetadata metadata = LaunchInterrupts.apartFromInterrupts(() -> MacOsSessionMetadata.read(directory, lease, acl));
      return Optional.of(new MacOsSessionOwner(metadata, lease, kernelFactory, budget, diagnostics));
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
        .orElseThrow(), metadata.signature(), reapBudget(deadlineNanos))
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
        .mismatches());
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
