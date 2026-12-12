package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class MacOsSessionOwner {
  private final Supplier<MacOsProcessAccess> kernelFactory;
  private final Duration budget;
  private final Consumer<String> diagnostics;
  private MacOsProcessAccess kernel;
  private MacOsSessionMetadata metadata;
  private MacOsSessionLease lease;
  private boolean removed;

  private MacOsSessionOwner(MacOsSessionMetadata metadata, MacOsSessionLease lease,
      Supplier<MacOsProcessAccess> kernelFactory, Duration budget, Consumer<String> diagnostics) {
    this.metadata = metadata;
    this.lease = lease;
    this.kernelFactory = kernelFactory;
    this.budget = budget.compareTo(Duration.ofSeconds(3)) < 0 ? Duration.ofSeconds(3) : budget;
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
      ResourceCleanup.afterFailure(failure, held::close);
    }
  }

  static MacOsSessionOwner recover(MacOsSessionMetadata metadata, MacOsSessionLease lease,
      Supplier<MacOsProcessAccess> kernelFactory, Duration budget, Consumer<String> diagnostics) {
    return new MacOsSessionOwner(metadata, lease, kernelFactory, budget, diagnostics);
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

  synchronized void withKeeper(MacOsKeeperRecord keeper) {
    metadata = metadata.withKeeper(keeper);
    persist();
  }

  synchronized MacOsSessionMetadata metadata() {
    return metadata;
  }

  synchronized void enroll(long pid) {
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

  synchronized void forceOwnedProcesses() {
    if (removed || metadata.retired() || metadata.root()
        .isEmpty()) {
      return;
    }
    retainLease();
    try {
      metadata.verifyMarkers();
      MacOsSessionReapResult result = new MacOsSessionReaper(kernel(), metadata.root()
          .orElseThrow(), metadata.signature(), budget)
          .run();
      metadata.verifyMarkers();
      diagnostics.accept("macOS session cleanup scans=" + result.scans() + " killed=" + result.killed()
          + " identity-mismatches=" + result.mismatches());
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot verify macOS session signature files", failure);
    }
  }

  synchronized boolean beforeDirectoryRemoval() {
    if (removed) {
      return false;
    }
    retainLease();
    if (!metadata.retired()) {
      forceOwnedProcesses();
      metadata = metadata.asRetired();
    }
    persist();
    deleteProfile();
    return true;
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

  synchronized void directoryRemoved() {
    removed = true;
  }

  synchronized void release() {
    MacOsSessionLease held = lease;
    lease = null;
    if (held != null) {
      held.close();
    }
  }

  private MacOsProcessAccess kernel() {
    if (kernel == null) {
      kernel = kernelFactory.get();
    }
    return kernel;
  }

  private void retainLease() {
    if (lease != null && lease.channel()
        .isOpen()) {
      return;
    }
    release();
    try {
      lease = MacOsSessionLease.acquire(metadata.directory())
          .orElseThrow(() -> new SandboxEstablishmentException("macOS session ownership lock is busy"));
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot reacquire macOS session ownership lock", failure);
    }
  }

  private void persist() {
    try {
      LaunchInterrupts.apartFromInterrupts(() -> {
        metadata.write(lease);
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
