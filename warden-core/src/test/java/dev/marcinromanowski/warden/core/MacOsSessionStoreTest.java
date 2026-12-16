package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MacOsSessionStoreTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofSeconds(1));

  @TempDir
  private Path temporary;

  @Test
  void theSecondOpenInTheSameJvmCannotReleaseTheActiveSessionsPosixLock() throws Exception {
    SessionSocketDirectory directory = directory();
    MacOsSessionOwner owner = owner(directory);
    try {
      assertThat(MacOsSessionLease.acquire(directory.path()))
          .isEmpty();
      sweep(new StubMacOsProcessAccess(), new ArrayList<>());
      assertThat(directory.path().resolve(MacOsSessionMetadata.FILE_NAME))
          .exists();
    } finally {
      TestSessions.release(owner);
    }
    assertThat(directory.path())
        .doesNotExist();
  }

  @Test
  void anInterruptOfTheCreatingThreadLeavesTheOwnershipRecordWrittenItsLockHeldAndTheFlagSet() throws Exception {
    SessionSocketDirectory directory = directory();
    MacOsSessionOwner owner;
    boolean kept;
    Thread.currentThread()
        .interrupt();
    try {
      owner = owner(directory);
    } finally {
      kept = Thread.interrupted();
    }
    try {
      assertThat(kept)
          .isTrue();
      assertThat(Files.size(directory.path()
          .resolve(MacOsSessionMetadata.FILE_NAME)))
          .isPositive();
      assertThat(MacOsSessionLease.acquire(directory.path()))
          .isEmpty();
    } finally {
      TestSessions.release(owner);
    }
  }

  @Test
  void thePendingSessionNeverOpensTheNativeBackendAndRemovesItsPairedProfile() throws Exception {
    final Path directory = abandon(false);
    Path profile;
    try (var files = Files.list(temporary.resolve(LauncherSessionDirectory.NAME))) {
      profile = files.filter(path -> path.toString()
          .endsWith(".sb"))
          .findFirst()
              .orElseThrow();
    }
    AtomicInteger opens = new AtomicInteger();

    sweep(directory.getParent(), () -> {
      opens.incrementAndGet();
      throw new IllegalStateException("No untrusted exec was acknowledged");
    }, _ -> {});

    assertThat(opens)
        .hasValue(0);
    assertThat(directory)
        .doesNotExist();
    assertThat(profile)
        .doesNotExist();
  }

  @Test
  void theSweepReapsTheSignatureMemberAfterItsOriginalJvmReleasesTheLease() throws Exception {
    final Path directory = abandon(true);
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = new MacOsProcessSnapshot(500, 501, 2, 201, 1);
    List<String> diagnostics = new ArrayList<>();

    sweep(kernel, diagnostics);

    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(directory)
        .doesNotExist();
    assertThat(diagnostics)
        .anyMatch(message -> message.startsWith("Reclaimed abandoned"));
  }

  @Test
  void cleanupFailurePreservesTheSignatureAndReleasesTheLeaseForTheNextSweep() throws Exception {
    final Path directory = abandon(true);
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = new MacOsProcessSnapshot(500, 501, 2, 201, 1);
    kernel.killError = 1;
    List<String> diagnostics = new ArrayList<>();

    sweep(kernel, diagnostics);

    assertThat(kernel.signals)
        .containsExactly(9);
    assertThat(directory.resolve(MacOsSessionMetadata.FILE_NAME))
        .exists();
    boolean retired = underLease(directory, acquired -> MacOsSessionMetadata.read(directory, acquired, new StubDirectoryAcl())
        .retired());
    assertThat(retired)
        .isFalse();
    kernel.killError = 0;
    sweep(kernel, diagnostics);
    assertThat(directory)
        .doesNotExist();
  }

  @Test
  void anInvalidMarkerRefusesSignalsAndKeepsEvidenceForDiagnostics() throws Exception {
    final Path directory = abandon(true);
    Path marker;
    marker = underLease(directory, acquired -> MacOsSessionMetadata.read(directory, acquired, new StubDirectoryAcl())
        .signature()
        .paths()
        .getFirst());
    Files.writeString(marker, "changed");
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    List<String> diagnostics = new ArrayList<>();

    sweep(kernel, diagnostics);

    assertThat(kernel.signals)
        .isEmpty();
    assertThat(directory)
        .exists();
    assertThat(diagnostics)
        .anyMatch(message -> message.contains("Cannot reclaim"));
  }

  @Test
  void thePreviousBootNeverSendsSignalsToReusedProcessIdentities() throws Exception {
    final Path directory = abandon(true);
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.boot = java.util.UUID.randomUUID();

    sweep(kernel, new ArrayList<>());

    assertThat(kernel.signals)
        .isEmpty();
    assertThat(kernel.sandboxQueries)
        .isZero();
    assertThat(directory)
        .doesNotExist();
  }

  @Test
  void thePartiallyRemovedRetiredSessionNeedsNoNativeBackendOrMissingMarkers() throws Exception {
    final Path directory = abandon(true);
    underLease(directory, acquired -> {
      MacOsSessionMetadata metadata = MacOsSessionMetadata.read(directory, acquired, new StubDirectoryAcl());
      metadata.asRetired()
          .write(acquired);
      Files.delete(metadata.signature()
          .paths()
          .getFirst());
      return null;
    });

    sweep(directory.getParent(), () -> {
      throw new IllegalStateException("Retired session has already finished process cleanup");
    }, _ -> {});

    assertThat(directory)
        .doesNotExist();
  }

  @Test
  void malformedMetadataCannotSelectAnOutsideProfileOrSendSignals() throws Exception {
    final Path directory = abandon(true);
    Path outside = Files.writeString(temporary.resolve("outside.sb"), "keep");
    Path metadata = directory.resolve(MacOsSessionMetadata.FILE_NAME);
    String text = Files.readString(metadata);
    String[] lines = text.split("\n", -1);
    lines[2] = outside.toString();
    Files.writeString(metadata, String.join("\n", lines));
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();

    sweep(kernel, new ArrayList<>());

    assertThat(kernel.signals)
        .isEmpty();
    assertThat(outside)
        .hasContent("keep");
    assertThat(directory)
        .exists();
  }

  @Test
  void anOwnershipHardLinkIsRefusedByTheLockedDescriptorsStatus() throws Exception {
    final Path directory = abandon(false);
    Path file = directory.resolve(MacOsSessionMetadata.FILE_NAME);
    Files.createLink(temporary.resolve("second-name"), file);

    assertThatThrownBy(() -> MacOsSessionLease.acquire(directory))
        .hasMessageContaining("private regular file");
    Files.delete(temporary.resolve("second-name"));
    MacOsSessionLease acquired = MacOsSessionLease.acquire(directory)
        .orElseThrow();
    assertThat(acquired.held())
        .isTrue();
    acquired.release();
  }

  @Test
  void cleanupDoesNotTraverseTheUserSymlinkOutsideItsSessionDirectory() throws Exception {
    final Path directory = abandon(false);
    Path outside = Files.writeString(temporary.resolve("keep"), "outside");
    Files.createSymbolicLink(directory.resolve("link"), outside);

    sweep(new StubMacOsProcessAccess(), new ArrayList<>());

    assertThat(outside)
        .hasContent("outside");
    assertThat(directory)
        .doesNotExist();
  }

  private Path abandon(boolean enroll) throws Exception {
    Path directory = directory()
        .path();
    Path profile = Files.createTempFile(directory.getParent(), "warden-sandbox-profile-", ".sb",
        java.nio.file.attribute.PosixFilePermissions.asFileAttribute(java.nio.file.attribute.PosixFilePermissions.fromString(
            "rw-------")));
    TestSessions.abandoned(directory, TIMEOUTS, Optional.of(profile), enroll);
    return directory;
  }

  private SessionSocketDirectory directory() {
    return LauncherSessionDirectory.create(temporary, new StubDirectoryAcl());
  }

  private static MacOsSessionOwner owner(SessionSocketDirectory directory) {
    return MacOsSessionOwner.create(directory.path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {});
  }

  private void sweep(StubMacOsProcessAccess kernel, List<String> diagnostics) {
    sweep(temporary.resolve(LauncherSessionDirectory.NAME), () -> kernel, diagnostics::add);
  }

  private static void sweep(Path parent, Supplier<MacOsProcessAccess> kernelFactory, Consumer<String> diagnostics) {
    MacOsSessionStore.sweep(parent, new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), kernelFactory,
        Optional.of(parent), UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted), TIMEOUTS, diagnostics);
  }

  private static <T> T underLease(Path directory, LeaseWork<T> work) throws IOException {
    MacOsSessionLease lease = MacOsSessionLease.acquire(directory)
        .orElseThrow();
    try {
      return work.apply(lease);
    } finally {
      lease.release();
    }
  }
}
