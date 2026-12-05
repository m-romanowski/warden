package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxTerminationTest {

  @TempDir
  static Path logs;

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final Duration READY_TIMEOUT = Duration.ofSeconds(20);
  private static final Duration POLL_INTERVAL = Duration.ofMillis(50);
  private static final Duration UNINTERRUPTED_RUN = Duration.ofSeconds(2);
  private static final String READY_MARKER = "PAYLOAD-READY";
  private static final String HANDLER_ENTERED = "HANDLER-ENTERED";
  private static final String HANDLER_COMPLETED = "HANDLER-COMPLETED";
  private static final int PAYLOAD_EXIT_CODE = 7;
  private static final int HANDLER_SECONDS = 1;

  private static final String SHUTS_ITSELF_DOWN = String.join(
      "; ",
      "trap 'echo " + HANDLER_ENTERED + "; sleep " + HANDLER_SECONDS + "; echo " + HANDLER_COMPLETED
          + "; exit " + PAYLOAD_EXIT_CODE + "' TERM",
      "echo " + READY_MARKER,
      "sleep 600 & wait"
  );

  private static final String NEVER_ACTS_ON_THE_REQUEST = String.join(
      "; ",
      "trap '' TERM",
      "echo " + READY_MARKER,
      "sleep 600 & wait"
  );

  @Test
  void letsThePayloadsOwnTerminationHandlerRunToCompletion(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path logFile = Files.createTempFile(logs, "warden-termination-handler-", ".log");

    try (SandboxedProcess process = launch(tempDirParameter.toRealPath(), logFile, SHUTS_ITSELF_DOWN)) {
      awaitReady(logFile);
      process.destroy();

      assertThat(process.waitFor(LAUNCH_TIMEOUT))
          .isTrue();
      assertThat(Files.readString(logFile))
          .contains(HANDLER_ENTERED)
          .contains(HANDLER_COMPLETED);
    }
  }

  @Test
  void reportsThePayloadsOwnExitCodeAfterItShutsItselfDown(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path logFile = Files.createTempFile(logs, "warden-termination-exit-code-", ".log");

    try (SandboxedProcess process = launch(tempDirParameter.toRealPath(), logFile, SHUTS_ITSELF_DOWN)) {
      awaitReady(logFile);
      process.destroy();

      assertThat(process.waitFor(LAUNCH_TIMEOUT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(PAYLOAD_EXIT_CODE);
    }
  }

  @Test
  void runsThePayloadAsAnOrdinaryProcessBesideTheNamespacesOwnInit(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path logFile = Files.createTempFile(logs, "warden-termination-pid-", ".log");

    try (
        SandboxedProcess process = launch(tempDirParameter.toRealPath(), logFile, "echo " + READY_MARKER + "=$$")
    ) {
      assertThat(process.waitFor(LAUNCH_TIMEOUT))
          .isTrue();
      assertThat(Files.readString(logFile))
          .contains(READY_MARKER + "=2");
    }
  }

  @Test
  void boundsTheGraceGivenToPayloadsThatNeverActOnTheRequest(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path logFile = Files.createTempFile(logs, "warden-termination-ignored-", ".log");
    SandboxedProcess process = launch(tempDirParameter.toRealPath(), logFile, NEVER_ACTS_ON_THE_REQUEST);

    try {
      awaitReady(logFile);
      process.destroy();

      assertThat(process.waitFor(UNINTERRUPTED_RUN))
          .isFalse();
    } finally {
      process.close();
    }

    assertThat(process.isAlive())
        .isFalse();
  }

  private static SandboxedProcess launch(Path workspaceRoot, Path logFile, String payload) {
    return new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(
            SandboxLaunchRequest.command("/bin/sh", "-c", payload)
                .sandboxRoot(workspaceRoot)
                .logFile(logFile.toFile())
                .build()
        );
  }

  private static void awaitReady(Path logFile) throws IOException {
    Instant deadline = Instant.now()
        .plus(READY_TIMEOUT);
    while (Instant.now()
        .isBefore(deadline)) {
      if (Files.readString(logFile)
          .contains(READY_MARKER)) {
        return;
      }
      sleep();
    }
    throw new AssertionError("the payload never reported itself ready, output: " + Files.readString(logFile));
  }

  private static void sleep() {
    try {
      Thread.sleep(POLL_INTERVAL.toMillis());
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
