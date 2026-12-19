package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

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
      assertThat(TestLeases.answer(directory.path()))
          .isEqualTo("BUSY");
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
      assertThat(TestLeases.answer(directory.path()))
          .isEqualTo("BUSY");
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
    MacOsSessionLease acquired = TestLeases.acquired(directory);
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

  @ParameterizedTest
  @ValueSource(strings = {"nothing", "directory before the sweep's verify", "directory before the real path",
      "record before the open", "permission denied at the open", "directory that fails the sweep's verify",
      "permission denied at the real path"})
  void sweepSaysNothingOfaRecordOrDirectoryThatVanishesAndReportsaRecordItCannotOpen(String vanish) throws Exception {
    Path directory = abandon(false);
    String name = directory.getFileName()
        .toString();
    Path record = directory.toRealPath()
        .resolve(MacOsSessionMetadata.FILE_NAME);
    List<MacOsSessionLease> held = new ArrayList<>();
    List<String> lines = new ArrayList<>();
    try {
      if (vanish.equals("directory before the sweep's verify")) {
        held.add(TestLeases.acquired(directory));
        held.add(TestLeases.acquired(abandon(false)));
      }
      if (vanish.equals("permission denied at the open")) {
        Files.setPosixFilePermissions(record, Set.of());
      }
      sweep(directory.getParent(), new VanishingAcl(vanish), lines::add);
    } finally {
      held.forEach(MacOsSessionLease::release);
      Files.setPosixFilePermissions(directory.getParent(), PosixFilePermissions.fromString("rwx------"));
      if (Files.exists(record)) {
        Files.setPosixFilePermissions(record, PosixFilePermissions.fromString("rw-------"));
      }
    }
    List<String> observed = new ArrayList<>(lines);
    observed.add("records left " + recordsUnder(directory.getParent()));

    assertThat(observed)
        .isEqualTo(switch (vanish) {
          case "nothing" -> List.of("Reclaimed abandoned macOS session " + name, "records left 0");
          case "directory before the sweep's verify" -> List.of("records left 1");
          case "directory before the real path", "record before the open" -> List.of("records left 0");
          case "permission denied at the open" -> List.of("Cannot reclaim macOS session " + name
              + ": java.io.IOException: Cannot open macOS session ownership file " + record + ", errno 13", "records left 1");
          case "directory that fails the sweep's verify" -> List.of("Cannot reclaim macOS session " + name
              + ": dev.marcinromanowski.warden.api.SandboxEstablishmentException: Launcher session directory must have no ACL"
              + " entries: " + directory, "records left 1");
          case "permission denied at the real path" -> List.of("Cannot reclaim macOS session " + name
              + ": java.nio.file.AccessDeniedException: " + directory, "records left 1");
          default -> throw new IllegalArgumentException(vanish);
        });
  }

  @Test
  void sessionDirectoryWhoseRecordCannotBeStatedIsUnreadAndRefusesEveryHint() throws Exception {
    Path directory = abandon(false);
    List<String> lines = new ArrayList<>();
    MacOsSweepOutcome outcome;
    Files.setPosixFilePermissions(directory, Set.of());
    try {
      outcome = TestSweeps.sweep(directory.getParent(), new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(),
          StubMacOsProcessAccess::new, Optional.of(directory.getParent()), UnaryOperator.identity())
          .portKeepers(TestPortKeepers::scripted), TIMEOUTS, lines::add);
    } finally {
      Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
    }

    assertThat(lines)
        .containsExactly("Cannot reclaim macOS session " + directory.getFileName() + ": java.nio.file.AccessDeniedException: "
            + directory.resolve(MacOsSessionMetadata.FILE_NAME));
    assertThatThrownBy(() -> outcome.refuseHinted(Optional.of(41_002)))
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("warden refuses this launch with control-plane port 41002, because it could not read the ports of"
            + " macOS session " + directory.getFileName());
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
    return TestSessionRoots.newSession(temporary, new StubDirectoryAcl());
  }

  private static MacOsSessionOwner owner(SessionSocketDirectory directory) {
    return TestOwners.create(directory.path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {});
  }

  private void sweep(StubMacOsProcessAccess kernel, List<String> diagnostics) {
    sweep(temporary.resolve(LauncherSessionDirectory.NAME), () -> kernel, diagnostics::add);
  }

  private static void sweep(Path parent, Supplier<MacOsProcessAccess> kernelFactory, Consumer<String> diagnostics) {
    TestSweeps.sweep(parent, new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), kernelFactory,
        Optional.of(parent), UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted), TIMEOUTS, diagnostics);
  }

  private static void sweep(Path parent, DirectoryAcl acl, Consumer<String> diagnostics) {
    TestSweeps.sweep(parent, new MacOsLaunchServices((_, _, _) -> {}, acl, () -> {
      throw new IllegalStateException("A pending session never opens the process table");
    }, Optional.of(parent), UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted), TIMEOUTS, diagnostics);
  }

  private static long recordsUnder(Path parent) throws IOException {
    try (Stream<Path> entries = Files.walk(parent, 2)) {
      return entries.filter(path -> path.getFileName()
              .toString()
              .equals(MacOsSessionMetadata.FILE_NAME))
          .count();
    }
  }

  private static boolean vanishAtTheFirstVerify(String vanish, Path verified) {
    switch (vanish) {
      case "nothing", "permission denied at the open" -> {
      }
      case "directory that fails the sweep's verify" -> {
        return true;
      }
      case "permission denied at the real path" -> {
        try {
          Files.setPosixFilePermissions(verified.getParent(), Set.of());
        } catch (IOException failure) {
          throw new UncheckedIOException(failure);
        }
      }
      case "directory before the sweep's verify" -> {
        try (Stream<Path> entries = Files.list(verified.getParent())) {
          entries.filter(entry -> entry.getFileName()
                  .toString()
                  .startsWith("ws-") && !entry.equals(verified))
              .forEach(MacOsSessionStoreTest::deleteTree);
        } catch (IOException failure) {
          throw new UncheckedIOException(failure);
        }
      }
      case "directory before the real path" -> deleteTree(verified);
      case "record before the open" -> deleteTree(verified.resolve(MacOsSessionMetadata.FILE_NAME));
      default -> throw new IllegalArgumentException(vanish);
    }
    return false;
  }

  private static void deleteTree(Path root) {
    try (Stream<Path> entries = Files.walk(root)) {
      for (Path entry : entries.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.delete(entry);
      }
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private static <T> T underLease(Path directory, LeaseWork<T> work) throws IOException {
    MacOsSessionLease lease = TestLeases.acquired(directory);
    try {
      return work.apply(lease);
    } finally {
      lease.release();
    }
  }

  private static final class VanishingAcl implements DirectoryAcl {

    private final String vanish;
    private boolean fired;

    private VanishingAcl(String vanish) {
      this.vanish = vanish;
    }

    @Override
    public boolean hasEntries(Path directory) {
      if (fired || directory.getFileName()
          .toString()
          .equals(MacOsSessionRootLock.FILE_NAME)) {
        return false;
      }
      fired = true;
      return vanishAtTheFirstVerify(vanish, directory);
    }

    @Override
    public void removeInherited(Path directory) {
    }
  }
}
