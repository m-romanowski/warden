package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

final class TestSessions {

  private static final int ENROLLED_ROOT = 42;

  private TestSessions() {
  }

  static OsSandboxedProcess open(Process process, ReservedProxy proxy, Path profile, Optional<URI> controlPlaneUri,
      SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    return open(TestLaunchServices.stubbed(), process, proxy, profile, controlPlaneUri, outbox, timeouts, portListeners);
  }

  static OsSandboxedProcess open(MacOsLaunchServices services, Process process, ReservedProxy proxy, Path profile,
      Optional<URI> controlPlaneUri, SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    Path parent = services.sessionRoot()
        .orElseThrow();
    return opened(teardown(services, LauncherSessionDirectory.create(parent, services.directoryAcl())
        .path(), proxy, profile, outbox, timeouts), process, controlPlaneUri, outbox, timeouts, portListeners);
  }

  static OsSandboxedProcess inDirectory(Path directory, Process process, ReservedProxy proxy, Path profile,
      SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    return opened(teardown(TestLaunchServices.stubbed(), directory, proxy, profile, outbox, timeouts), process, Optional.empty(),
        outbox, timeouts, portListeners);
  }

  static MacOsSessionTeardown teardown(MacOsLaunchServices services, Path directory, ReservedProxy proxy, Path profile,
      SessionOutbox outbox, SandboxTimeouts timeouts) {
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(outbox, timeouts, proxy.reservation(), services);
    teardown.madeDirectory(directory);
    teardown.owned(MacOsSessionOwner.create(directory, services.directoryAcl(), services.kernelFactory(), timeouts,
        outbox.sink(LineClass.EVENT)));
    attach(teardown, proxy.server(), profile);
    return teardown;
  }

  static MacOsSessionTeardown prepared(MacOsLaunchServices services, ProxyReservation reservation, SessionOutbox outbox,
      SandboxTimeouts timeouts) {
    Path directory = LauncherSessionDirectory.create(services.sessionRoot()
        .orElseThrow(), services.directoryAcl())
        .path();
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(outbox, timeouts, reservation, services);
    teardown.madeDirectory(directory);
    teardown.owned(MacOsSessionOwner.create(directory, services.directoryAcl(), services.kernelFactory(), timeouts,
        outbox.sink(LineClass.EVENT)));
    return teardown;
  }

  static OsSandboxedProcess openPrepared(MacOsSessionTeardown prepared, Process process, SandboxProxyServer proxy, Path profile,
      Optional<URI> controlPlaneUri, SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    attach(prepared, proxy, profile);
    return opened(prepared, process, controlPlaneUri, outbox, timeouts, portListeners);
  }

  private static void attach(MacOsSessionTeardown teardown, SandboxProxyServer proxy, Path profile) {
    teardown.servedBy(proxy);
    if (profile != null) {
      teardown.profileAt(profile);
    }
  }

  static void release(MacOsSessionOwner owner) {
    Path directory = owner.metadata()
        .directory();
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(SessionOutbox.over(_ -> {}, timeouts), timeouts,
        TestReservations.unbudgeted(), servicesAt(directory.getParent()));
    teardown.madeDirectory(directory);
    teardown.owned(owner);
    teardown.handOver();
    teardown.close();
  }

  static void abandoned(Path directory, SandboxTimeouts timeouts, Optional<Path> profile, boolean enrolled) throws IOException {
    Path control = Files.createDirectory(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    LauncherSessionDirectory.verify(control, new StubDirectoryAcl());
    MacOsSessionFile.create(directory.resolve(MacOsSessionMetadata.FILE_NAME));
    MacOsSessionLease lease = MacOsSessionLease.acquire(directory)
        .orElseThrow();
    try {
      MacOsSessionMetadata metadata = MacOsSessionMetadata.create(directory, new StubDirectoryAcl(), MacOsSessionBounds.of(
          timeouts));
      if (profile.isPresent()) {
        metadata = metadata.withProfile(profile.orElseThrow());
      }
      if (enrolled) {
        metadata = metadata.withRoot(new MacOsSessionRoot(ENROLLED_ROOT, 501, 200, StubMacOsProcessAccess.BOOT));
      }
      metadata.write(lease);
    } finally {
      lease.release();
    }
  }

  static void deleteOwnerless(Path directory) {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(SessionOutbox.over(_ -> {}, timeouts), timeouts,
        TestReservations.unbudgeted(), servicesAt(directory.getParent()));
    teardown.madeDirectory(directory);
    teardown.handOver();
    teardown.close();
  }

  private static MacOsLaunchServices servicesAt(Path parent) {
    return new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), StubMacOsLaunchAccess::new, Optional.of(parent),
        UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted);
  }

  private static OsSandboxedProcess opened(MacOsSessionTeardown teardown, Process process, Optional<URI> controlPlaneUri,
      SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    teardown.started(process);
    OsSandboxedProcess opened = OsSandboxedProcess.inSession(process, teardown, controlPlaneUri, outbox, timeouts, portListeners);
    teardown.handOver();
    return opened;
  }
}
