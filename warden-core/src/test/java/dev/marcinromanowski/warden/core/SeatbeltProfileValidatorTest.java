package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SeatbeltProfileValidatorTest {

  @TempDir
  private Path temporary;

  private static final Duration TIMEOUT = Duration.ofMillis(37);
  private static final Path SANDBOX_EXEC = Path.of("/usr/bin/sandbox-exec");

  @Test
  void successfulCheckRemovesItsOwnerOnlyOutputFromTheRequestedDirectory() throws IOException {
    StubProcess process = new StubProcess();
    Path[] created = new Path[1];
    SeatbeltCommand checked = SeatbeltCommand.byFile(SANDBOX_EXEC, temporary.resolve("profile.sb"));
    SeatbeltProfileValidator.verify(checked, temporary, TIMEOUT, (command, output) -> {
      created[0] = output;
      assertThat(command)
          .isEqualTo(checked.wrap(List.of("/usr/bin/true")));
      assertThat(output.getParent())
          .isEqualTo(temporary);
      assertThat(Files.getPosixFilePermissions(output))
          .isEqualTo(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
      return process;
    });

    assertThat(created[0])
        .doesNotExist();
    assertThat(process.waitedNanos)
        .containsExactly(TIMEOUT.toNanos());
  }

  @Test
  void timedOutCheckIsKilledAndItsOutputIsRemoved() {
    StubProcess process = new StubProcess();
    process.waits.clear();
    process.waits.add(false);
    Path[] output = new Path[1];

    assertThatThrownBy(() -> SeatbeltProfileValidator.verify(SeatbeltCommand.byFile(SANDBOX_EXEC,
        temporary.resolve("profile")), temporary, TIMEOUT,
        (_, log) -> {
          output[0] = log;
          return process;
        }))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("timed out");
    assertThat(process.forced)
        .isEqualTo(1);
    assertThat(output[0])
        .doesNotExist();
  }

  @Test
  void interruptedCheckRestoresTheInterruptFlagKillsTheCheckAndRemovesItsOutput() {
    StubProcess process = new StubProcess();
    process.interruptNext = true;
    Path[] output = new Path[1];
    try {
      assertThatThrownBy(() -> SeatbeltProfileValidator.verify(SeatbeltCommand.byFile(SANDBOX_EXEC,
        temporary.resolve("profile")), temporary, TIMEOUT,
          (_, log) -> {
            output[0] = log;
            return process;
          }))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("interrupted");
      assertThat(Thread.currentThread().isInterrupted())
          .isTrue();
      assertThat(process.forced)
          .isEqualTo(1);
      assertThat(output[0])
          .doesNotExist();
    } finally {
      Thread.interrupted();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {65, 71})
  void theParseOrKernelApplicationRefusalIncludesTheReasonAndRemovesTheOutput(int code) {
    StubProcess process = new StubProcess();
    process.code = code;
    Path[] output = new Path[1];

    assertThatThrownBy(() -> SeatbeltProfileValidator.verify(SeatbeltCommand.byFile(SANDBOX_EXEC,
        temporary.resolve("profile")), temporary, TIMEOUT,
        (_, log) -> {
          output[0] = log;
          Files.writeString(log, "sandbox-exec: sandbox_init: Operation not permitted");
          return process;
        }))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("exit " + code)
        .hasMessageContaining("sandbox_init: Operation not permitted");
    assertThat(output[0])
        .doesNotExist();
  }

  @Test
  void execvpRefusalOfTheCheckHelperConfirmsTheProfileWasApplied() {
    StubProcess process = new StubProcess();
    process.code = 71;
    SeatbeltProfileValidator.verify(SeatbeltCommand.byFile(SANDBOX_EXEC, temporary.resolve("profile")), temporary, TIMEOUT, (_, log) -> {
      Files.writeString(log, "sandbox-exec: execvp() of '/usr/bin/true' failed: Operation not permitted");
      return process;
    });

    assertThat(process.forced)
        .isZero();
  }

  @Test
  void outputCleanupFailureIsSuppressedOnTheOriginalTimeout() {
    StubProcess process = new StubProcess();
    process.waits.clear();
    process.waits.add(false);

    assertThatThrownBy(() -> SeatbeltProfileValidator.verify(SeatbeltCommand.byFile(SANDBOX_EXEC,
        temporary.resolve("profile")), temporary, TIMEOUT,
        (_, log) -> {
          Files.delete(log);
          Files.createDirectory(log);
          Files.createFile(log.resolve("stuck"));
          return process;
        }))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("timed out")
        .satisfies(failure -> assertThat(failure.getSuppressed())
            .singleElement()
            .isInstanceOf(UncheckedIOException.class));
  }
}
