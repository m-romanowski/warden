package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class SeatbeltProfileValidator {

  private static final String CHECK_HELPER = "/usr/bin/true";

  private SeatbeltProfileValidator() {
  }

  static void verify(SeatbeltCommand profile, Path temporaryDirectory, Duration timeout) {
    List<String> command = profile.wrap(List.of(CHECK_HELPER));
    ProcessStartPolicy.refuseWhereForbidden(SeatbeltProfileValidator.class, command);
    verify(profile, temporaryDirectory, timeout, SeatbeltProfileValidator::start);
  }

  static void verify(SeatbeltCommand profile, Path temporaryDirectory, Duration timeout, ProfileCheckStarter starter) {
    Path output;
    try {
      output = Files.createTempFile(temporaryDirectory, "warden-profile-check-", ".log",
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Failed to create Seatbelt profile check output", failure);
    }
    try {
      check(profile, output, timeout, starter);
    } catch (RuntimeException | Error failure) {
      LaunchCleanup.releaseOnto(failure, () -> deleteOutput(output));
      throw failure;
    }
    deleteOutput(output);
  }

  private static void check(SeatbeltCommand profile, Path output, Duration timeout, ProfileCheckStarter starter) {
    try (ProfileCheckProcess running = new ProfileCheckProcess(
        starter.start(profile.wrap(List.of(CHECK_HELPER)), output))) {
      Process process = running.process();
      if (!process.waitFor(timeout.toNanos(), TimeUnit.NANOSECONDS)) {
        throw new SandboxEstablishmentException("Seatbelt profile check timed out before payload launch");
      }
      String reason;
      try (var input = Files.newInputStream(output)) {
        reason = new String(input.readNBytes(8192), StandardCharsets.UTF_8)
            .strip();
      }
      boolean helperExecutionRefused = process.exitValue() == 71
          && reason.startsWith("sandbox-exec: execvp() of '" + CHECK_HELPER + "' failed: ");
      if (process.exitValue() != 0 && !helperExecutionRefused) {
        throw new SandboxEstablishmentException(
            "Kernel refused Seatbelt profile before payload launch (exit " + process.exitValue() + "): " + reason);
      }
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Failed to start or read Seatbelt profile check before payload launch", failure);
    } catch (InterruptedException failure) {
      Thread.currentThread()
          .interrupt();
      throw LaunchInterrupts.refused("while warden checked the session's profile", failure);
    }
  }

  private static Process start(List<String> command, Path output) throws IOException {
    return EmptyEnvironment.builderFor(command)
        .redirectErrorStream(true)
        .redirectOutput(output.toFile())
        .start();
  }

  private static void deleteOutput(Path output) {
    try {
      Files.deleteIfExists(output);
    } catch (IOException failure) {
      throw new UncheckedIOException("Failed to delete Seatbelt profile check output", failure);
    }
  }

}
