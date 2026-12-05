package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class PrivilegedProcesses {

  private PrivilegedProcesses() {
  }

  static void run(List<String> command, String standardInput, SandboxTimeouts timeouts) {
    List<String> withSudo = new ArrayList<>();
    withSudo.add("sudo");
    withSudo.addAll(Preconditions.nonNull(command, "command"));
    Process process = start(withSudo);
    PrivilegedCommandOutputDrain drain = PrivilegedCommandOutputDrain.start(process);
    writeInput(process, Preconditions.nonNull(standardInput, "standardInput"));
    int exitCode = awaitExit(process, withSudo, timeouts.privilegedCommand());
    String output = drain.await(timeouts.privilegedOutputDrain());
    if (exitCode != 0) {
      throw new SandboxEstablishmentException(
          "Privileged command failed (exit=" + exitCode + "): " + withSudo + " output: " + output
      );
    }
  }

  static Process start(List<String> command) {
    ProcessStartPolicy.refuseWhereForbidden(PrivilegedProcesses.class, command);
    try {
      return new ProcessBuilder(command)
          .redirectErrorStream(true)
          .start();
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to start privileged command: " + command, e);
    }
  }

  private static void writeInput(Process process, String standardInput) {
    try (var sink = process.getOutputStream()) {
      sink.write(standardInput.getBytes(StandardCharsets.UTF_8));
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to hand the privileged command its input", e);
    }
  }

  private static int awaitExit(Process process, List<String> command, Duration commandTimeout) {
    boolean finished;
    try {
      finished = process.waitFor(commandTimeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread()
          .interrupt();
      throw new PrivilegedOutcomeUnknownException("Interrupted while running privileged command: " + command, e);
    }
    if (!finished) {
      process.destroyForcibly();
      throw new PrivilegedOutcomeUnknownException("Privileged command timed out: " + command);
    }
    return process.exitValue();
  }
}
