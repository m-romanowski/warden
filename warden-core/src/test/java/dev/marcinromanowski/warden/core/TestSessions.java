package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;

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
    return opened(teardown(services, TestSessionRoots.newSession(parent, services.directoryAcl())
        .path(), proxy, profile, outbox, timeouts), process, controlPlaneUri, outbox, timeouts, portListeners);
  }

  static OsSandboxedProcess inDirectory(Path directory, Process process, ReservedProxy proxy, Path profile,
      SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    return opened(teardown(TestLaunchServices.stubbed(), directory, proxy, profile, outbox, timeouts), process, Optional.empty(),
        outbox, timeouts, portListeners);
  }

  static MacOsSessionTeardown teardown(MacOsLaunchServices services, Path directory, ReservedProxy proxy, Path profile,
      SessionOutbox outbox, SandboxTimeouts timeouts) {
    MacOsSessionTeardown teardown = preparedIn(services, directory, proxy.reservation(), outbox, timeouts);
    attach(teardown, proxy.server(), profile);
    return teardown;
  }

  static MacOsSessionTeardown prepared(MacOsLaunchServices services, ProxyReservation reservation, SessionOutbox outbox,
      SandboxTimeouts timeouts) {
    return preparedIn(services, TestSessionRoots.newSession(services.sessionRoot()
        .orElseThrow(), services.directoryAcl())
        .path(), reservation, outbox, timeouts);
  }

  static MacOsSessionTeardown preparedIn(MacOsLaunchServices services, Path directory, ProxyReservation reservation,
      SessionOutbox outbox, SandboxTimeouts timeouts) {
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(outbox, timeouts, reservation, services);
    teardown.madeDirectory(directory);
    teardown.owned(TestOwners.create(directory, services.directoryAcl(), services.kernelFactory(), timeouts,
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
    abandoned(directory, timeouts, profile, enrolled, Optional.empty());
  }

  static void abandoned(Path directory, SandboxTimeouts timeouts, Optional<Path> profile, boolean enrolled,
      Optional<MacOsSessionPorts> ports) throws IOException {
    Path control = Files.createDirectory(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    LauncherSessionDirectory.verify(control, new StubDirectoryAcl());
    MacOsSessionFile.create(directory.resolve(MacOsSessionMetadata.FILE_NAME));
    MacOsSessionLease lease = TestLeases.acquired(directory);
    try {
      MacOsSessionMetadata metadata = MacOsSessionMetadata.create(directory, directory.resolve(MacOsSessionMetadata.FILE_NAME),
          new StubDirectoryAcl(), MacOsSessionBounds.of(timeouts));
      if (profile.isPresent()) {
        metadata = metadata.withProfile(profile.orElseThrow());
      }
      if (enrolled) {
        metadata = metadata.withRoot(new MacOsSessionRoot(ENROLLED_ROOT, 501, 200, StubMacOsProcessAccess.BOOT));
      }
      if (ports.isPresent()) {
        metadata = metadata.withPorts(ports.orElseThrow());
      }
      metadata.write(lease);
    } finally {
      lease.release();
    }
  }

  static void asVersion1(Path directory) throws IOException {
    Path record = directory.resolve(MacOsSessionMetadata.FILE_NAME);
    List<String> lines = new String(Files.readAllBytes(record), StandardCharsets.UTF_8)
        .replace("\0", "")
        .lines()
        .toList();
    StringBuilder text = new StringBuilder("warden-seatbelt-session-v1\n");
    lines.subList(1, 4)
        .forEach(line -> text.append(line)
            .append('\n'));
    lines.subList(9, 9 + MacOsSessionSignature.BITS)
        .forEach(line -> text.append(line)
            .append('\n'));
    Files.writeString(record, text, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS);
  }

  static void deleteOwnerless(Path directory) {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(SessionOutbox.over(_ -> {}, timeouts), timeouts,
        TestReservations.unbudgeted(), servicesAt(directory.getParent()));
    teardown.madeDirectory(directory);
    teardown.handOver();
    teardown.close();
  }

  static void failedLaunch(Path directory, Throwable launchFailure) {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(SessionOutbox.over(_ -> {}, timeouts), timeouts,
        TestReservations.unbudgeted(), servicesAt(directory.getParent()));
    teardown.madeDirectory(directory);
    teardown.failedLaunch(launchFailure);
  }

  static String causeChain(Throwable failure) {
    return Stream.iterate(failure, Objects::nonNull, Throwable::getCause)
        .map(Throwable::toString)
        .collect(Collectors.joining(", caused by "));
  }

  private static MacOsLaunchServices servicesAt(Path parent) {
    return new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), StubMacOsLaunchAccess::new, Optional.of(parent),
        UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted);
  }

  private static OsSandboxedProcess opened(MacOsSessionTeardown teardown, Process process, Optional<URI> controlPlaneUri,
      SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    teardown.guardedBy(OsSandboxedProcess.bindGuardStarter(teardown, controlPlaneUri, outbox, timeouts, portListeners));
    teardown.started(process);
    OsSandboxedProcess opened = OsSandboxedProcess.inSession(process, teardown, controlPlaneUri, outbox);
    teardown.handOver();
    return opened;
  }
}
