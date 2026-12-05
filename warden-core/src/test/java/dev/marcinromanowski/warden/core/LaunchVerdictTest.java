package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.lang.ref.Cleaner;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LaunchVerdictTest {

  private static final IllegalStateException PID_REFUSED = new IllegalStateException("the pid could not be read");

  @TempDir
  Path scratch;
  private Path sessions;

  @BeforeEach
  void openTheSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-launch-");
  }

  @AfterEach
  void removeTheSessionsDirectory() throws IOException {
    try (Stream<Path> walked = Files.walk(sessions)) {
      for (Path entry : walked.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  @Test
  void launchFailingAfterTheCaptureWithItsEndConfirmedAndAnUnreadableScanCarriesNoUnconfirmedEnd() {
    Throwable thrown = failingBeforeTheProcessObject(() -> PollOutcome.READABLE, sessionId -> SandboxEndScanOutcome.unreadable(
        "proc refused"));

    assertThat(thrown)
        .isSameAs(PID_REFUSED);
    assertThat(thrown.getSuppressed())
        .noneMatch(SandboxEndUnconfirmedException.class::isInstance);
  }

  @Test
  void launchFailingAfterTheCaptureWhoseEndIsReadOnlyAfterTheScanCarriesNoUnconfirmedEnd() {
    AtomicBoolean scanned = new AtomicBoolean();

    Throwable thrown = failingBeforeTheProcessObject(() -> scanned.get() ? PollOutcome.READABLE : PollOutcome.CLEAN, sessionId -> {
      scanned.set(true);
      return SandboxEndScanOutcome.empty();
    });

    assertThat(thrown)
        .isSameAs(PID_REFUSED);
    assertThat(thrown.getSuppressed())
        .noneMatch(SandboxEndUnconfirmedException.class::isInstance);
  }

  @Test
  void launchFailingOnItsStartedLineWhoseEndIsNeverReadCarriesTheUnconfirmedEnd() {
    Process outer = new ScriptedProcess(() -> false, Stream::of);
    StubBwrapLaunchHost host = StubBwrapLaunchHost.scanningAndCapturing(sessions, () -> outer, sessionId -> SandboxEndScanOutcome
        .empty(), (launched, diagnostics) -> NoNamespace.endOf(new FakeInitPidfd(new CopyOnWriteArrayList<>(),
            () -> PollOutcome.CLEAN, () -> KillAnswer.SENT)));
    BwrapSandboxedProcessLauncher launcher = launcher(host, message -> {
      if (message.startsWith("sandboxed process started")) {
        throw new IllegalStateException("the started line failed");
      }
    });

    Throwable thrown = catchThrowable(() -> launcher.launch(request()));

    assertThat(thrown.getSuppressed())
        .anySatisfy(suppressed -> assertThat(suppressed)
            .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.reason())
                .isEqualTo(SandboxEndUnconfirmedReason.INIT_NOT_ENDED)));
  }

  @Test
  void launchWhoseCaptureIsRefusedAndWhoseScanCannotReadProcCarriesThatUnconfirmedEnd() {
    SandboxEstablishmentException refused = new SandboxEstablishmentException("no init");
    Process outer = new ScriptedProcess(() -> false, Stream::of);
    StubBwrapLaunchHost host = StubBwrapLaunchHost.scanningAndCapturing(sessions, () -> outer, sessionId -> SandboxEndScanOutcome
        .unreadable("proc refused"), (launched, diagnostics) -> {
          throw refused;
        });
    BwrapSandboxedProcessLauncher launcher = launcher(host, message -> {});

    Throwable thrown = catchThrowable(() -> launcher.launch(request()));

    assertThat(thrown)
        .isSameAs(refused);
    assertThat(thrown.getSuppressed())
        .anySatisfy(suppressed -> assertThat(suppressed)
            .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.reason())
                .isEqualTo(SandboxEndUnconfirmedReason.NO_INIT_CAPTURED_AND_SCAN_REFUSED)));
  }

  @Test
  void pollFailureReportOfTheCapturedPidfdReachesTheConsumerOnTheClosingThreadOnlyAfterTheVerdict() throws IOException {
    List<String> seen = new CopyOnWriteArrayList<>();
    AtomicReference<InitPidfd> pidfd = new AtomicReference<>();
    Process outer = new ScriptedProcess(() -> false, Stream::of);
    StubBwrapLaunchHost host = StubBwrapLaunchHost.scanningAndCapturing(sessions, () -> outer, sessionId -> SandboxEndScanOutcome
        .empty(), (launched, diagnostics) -> {
          pidfd.set(PidfdState.open(new RecordingPidfdBinding()
              .polling(0x8, 0x1), Cleaner.create(), 990_007, (CloseDiagnostics) diagnostics));
          return NoNamespace.endOf(pidfd.get());
        });
    Thread closing = Thread.currentThread();
    BwrapSandboxedProcessLauncher launcher = launcher(host, line -> {
      if (line.startsWith("polling the pidfd")) {
        seen.add("closed=" + (pidfd.get()
            .kill() != KillAnswer.SENT) + " on the closing thread=" + (Thread.currentThread() == closing));
      }
    });
    SandboxedProcess launched = launcher.launch(request());

    launched.close();

    assertThat(seen)
        .containsExactly("closed=true on the closing thread=true");
  }

  private Throwable failingBeforeTheProcessObject(Supplier<PollOutcome> polls, SessionScan scan) {
    Process outer = new PidRefusedOnce(new ScriptedProcess(() -> false, Stream::of), PID_REFUSED);
    StubBwrapLaunchHost host = StubBwrapLaunchHost.scanningAndCapturing(sessions, () -> outer, scan, (launched, diagnostics) -> NoNamespace
        .endOf(new FakeInitPidfd(new CopyOnWriteArrayList<>(), polls, () -> KillAnswer.SENT)));
    BwrapSandboxedProcessLauncher launcher = launcher(host, message -> {});
    return catchThrowable(() -> launcher.launch(request()));
  }

  private BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host, Consumer<String> diagnostics) {
    return TestHostTools.trustedLauncher(diagnostics, host);
  }

  private SandboxLaunchRequest request() throws IOException {
    Path root = scratch.toRealPath();
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch-" + System.nanoTime() + ".log")
            .toFile())
        .build();
  }
}
