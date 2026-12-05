package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SessionKeptByTheHelperTest {

  private static final String SESSION = "0123456789abcdef0123456789abcdef";
  private static final String KEPT = "the policy helper found a task of the session still alive (exit 75)";

  private Path sessions;
  private final List<Runnable> afterTheRow = new CopyOnWriteArrayList<>();

  @TempDir
  private Path scratch;

  @BeforeEach
  void openTheSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-kept-");
  }

  @AfterEach
  void removeTheSessionsDirectory() throws IOException {
    afterTheRow.forEach(Runnable::run);
    try (Stream<Path> tree = Files.walk(sessions)) {
      for (Path entry : tree.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  @Test
  void helperExitsSeventyFiveAndSeventySevenAreKeepsZeroIsaRemovalAndAnyOtherExitThrows() throws IOException {
    Path nothingListed = Files.createDirectories(scratch.resolve("profiles"));

    Optional<String> carrier = unloadAnswering(75, nothingListed);
    Optional<String> undecided = unloadAnswering(77, nothingListed);
    Optional<String> removed = unloadAnswering(0, nothingListed);
    Throwable refused = catchThrowable(() -> unloadAnswering(64, nothingListed));

    assertThat(carrier)
        .hasValueSatisfying(why -> assertThat(why)
            .contains("exit 75", "warden-unload-decider: D1"));
    assertThat(undecided)
        .hasValueSatisfying(why -> assertThat(why)
            .contains("exit 77", "warden-unload-decider: D1"));
    assertThat(removed)
        .isEmpty();
    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("exit=64");
  }

  @Test
  void closeOfaSessionTheHelperKeepsLeavesItsDirectoryAndReportsItKept() throws IOException {
    Path root = Files.createDirectory(sessions.resolve(SESSION));
    List<String> reported = new ArrayList<>();
    BwrapSessionLock lock = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    BwrapSession session = new BwrapSession(root, lock, SandboxTimeouts.defaults(), () -> Optional.of(KEPT),
        _ -> SandboxEndScanOutcome.empty(), CloseDiagnostics.over(reported::add));

    session.close();

    assertThat(root)
        .isDirectory();
    assertThat(reported)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("kept sandbox session " + SESSION)
            .contains(KEPT));
  }

  @Test
  void sweepOfaSessionTheHelperKeepsLeavesItsDirectoryAndReportsItKeptAndNotReclaimed() throws IOException {
    Path root = Files.createDirectory(sessions.resolve(SESSION));
    List<String> reported = new ArrayList<>();

    BwrapSessionStore.sweep(sessions, (swept, lock) -> BwrapSessions.nothingAlive(swept, lock, SandboxTimeouts.defaults(),
        () -> Optional.of(KEPT)), reported::add);

    assertThat(root)
        .isDirectory();
    assertThat(reported)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("kept sandbox session " + SESSION)
            .doesNotContain("reclaimed"));
  }

  @Test
  void launchFailureWhoseSessionTheHelperKeepsLeavesItsDirectoryAndReportsItKept() throws IOException {
    SandboxEstablishmentException policyFailure = new SandboxEstablishmentException("policy refused");
    List<String> reported = new CopyOnWriteArrayList<>();
    Path root = scratch.toRealPath();
    BwrapSandboxedProcessLauncher launcher = TestHostTools.trustedLauncher(reported::add,
        StubBwrapLaunchHost.keptByTheHelper(sessions, KEPT, () -> {
          throw policyFailure;
        }));

    Throwable thrown = catchThrowable(() -> launcher.launch(SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile())
        .build()));

    assertThat(thrown)
        .isSameAs(policyFailure);
    assertThat(sessionDirectories())
        .singleElement()
        .satisfies(entry -> assertThat(AppArmorSessionProfileNames.isSessionId(entry))
            .isTrue());
    assertThat(reported)
        .anySatisfy(line -> assertThat(line)
            .startsWith("kept sandbox session ")
            .contains(KEPT));
  }

  @Test
  void verdictOfaSessionTheHelperKeepsLeavesItsDirectoryAndReportsItKept() throws IOException {
    List<String> delivered = new CopyOnWriteArrayList<>();
    BwrapSandboxedProcess process = new VerdictRig(sessions, delivered, new CopyOnWriteArrayList<>(), afterTheRow,
        new AtomicReference<>())
        .keptByTheHelper(KEPT)
        .graceful(Duration.ofMillis(100))
        .build();

    process.close();

    assertThat(sessionDirectories())
        .singleElement()
        .satisfies(entry -> assertThat(AppArmorSessionProfileNames.isSessionId(entry))
            .isTrue());
    assertThat(delivered)
        .anySatisfy(line -> assertThat(line)
            .startsWith("kept sandbox session ")
            .contains(KEPT));
  }

  @Test
  void helperDeadlineIsThePrivilegedCommandLessTwoSecondsClampedAndTheSweepsIsItsRemainingBoundClamped() {
    long now = System.nanoTime();

    assertThat(AppArmorSessionPolicy.helperDeadlineMillis(SandboxTimeouts.defaults()
        .withPrivilegedCommand(Duration.ofMinutes(20))))
        .isEqualTo(600000);
    assertThat(AppArmorSessionPolicy.helperDeadlineMillis(SandboxTimeouts.defaults()
        .withPrivilegedCommand(Duration.ofSeconds(1))))
        .isEqualTo(1000);
    assertThat(AppArmorSessionPolicy.helperDeadlineMillis(SandboxTimeouts.defaults()))
        .isEqualTo(178000);
    assertThat(BwrapSessionStore.sweepDeadlineMillis(now + BwrapSessionStore.SWEEP_BOUND.toNanos(), now))
        .isEqualTo(5000);
    assertThat(BwrapSessionStore.sweepDeadlineMillis(now, now + Duration.ofSeconds(9)
        .toNanos()))
        .isEqualTo(1000);
    assertThat(AppArmorSessionPolicy.unloadCommand(SESSION, 5000))
        .containsExactly(AppArmorSessionPolicy.POLICY_HELPER.toString(), "unload", SESSION, "5000");
  }

  private List<String> sessionDirectories() throws IOException {
    try (Stream<Path> listed = Files.list(sessions)) {
      return listed.filter(Files::isDirectory)
          .map(entry -> entry.getFileName()
              .toString())
          .toList();
    }
  }

  private static Optional<String> unloadAnswering(int exit, Path loadedProfiles) {
    return AppArmorSessionPolicy.unload(SESSION, SandboxTimeouts.defaults(), 1000, Path.of("/usr/bin/sudo"), loadedProfiles,
        _ -> {
          try {
            return TestProcesses.start(List.of("/bin/sh", "-c", "cat > /dev/null; echo warden-unload-decider: D1; exit " + exit));
          } catch (IOException failed) {
            throw new UncheckedIOException(failed);
          }
        });
  }
}
