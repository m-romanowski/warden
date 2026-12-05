package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.function.LongSupplier;

final class PrivilegedProcesses {

  private PrivilegedProcesses() {
  }

  static final String NON_INTERACTIVE = "-n";
  private static final LongSupplier MONOTONIC = System::nanoTime;

  static void run(Path sudo, List<String> command, String standardInput, SandboxTimeouts timeouts) {
    runPrivileged(sudo, command, standardInput, timeouts, false, PrivilegedProcesses::start);
  }

  static void run(Path sudo, List<String> command, String standardInput, SandboxTimeouts timeouts,
      Function<List<String>, Process> starter) {
    runPrivileged(sudo, command, standardInput, timeouts, false, starter);
  }

  static void runThroughInterrupts(Path sudo, List<String> command, String standardInput, SandboxTimeouts timeouts) {
    runThroughInterrupts(sudo, command, standardInput, timeouts, PrivilegedProcesses::start);
  }

  static void runThroughInterrupts(
      Path sudo,
      List<String> command,
      String standardInput,
      SandboxTimeouts timeouts,
      Function<List<String>, Process> starter
  ) {
    boolean interrupted = Thread.interrupted();
    try {
      runPrivileged(sudo, command, standardInput, timeouts, true, starter);
    } finally {
      if (interrupted || Thread.interrupted()) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private static void runPrivileged(
      Path sudo,
      List<String> command,
      String standardInput,
      SandboxTimeouts timeouts,
      boolean throughInterrupts,
      Function<List<String>, Process> starter
  ) {
    List<String> withSudo = new ArrayList<>();
    withSudo.add(Preconditions.nonNull(sudo, "sudo")
        .toString());
    withSudo.add(NON_INTERACTIVE);
    withSudo.addAll(Preconditions.nonNull(command, "command"));
    Process process = starter.apply(withSudo);
    PrivilegedCommandOutputDrain drain = PrivilegedCommandOutputDrain.start(process);
    writeInput(process, Preconditions.nonNull(standardInput, "standardInput"));
    int exitCode = throughInterrupts ? awaitExitThroughInterrupts(process, withSudo, timeouts.privilegedCommand())
        : awaitExit(process, withSudo, timeouts.privilegedCommand());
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
      return EmptyEnvironment.builderFor(command)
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

  static int awaitExitThroughInterrupts(Process process, List<String> command, Duration commandTimeout) {
    return awaitExitThroughInterrupts(process, command, commandTimeout, MONOTONIC);
  }

  static int awaitExitThroughInterrupts(Process process, List<String> command, Duration commandTimeout, LongSupplier time) {
    InterruptRecord interrupts = new InterruptRecord();
    interrupts.takeTheThreadsFlag();
    try {
      return exitValueOrTimedOut(process, command, ExitWait.blockUntilExited(process, commandTimeout, time, true, interrupts));
    } finally {
      interrupts.restore();
    }
  }

  static int awaitExit(Process process, List<String> command, Duration commandTimeout, LongSupplier time) {
    InterruptRecord interrupts = new InterruptRecord();
    ExitWaitOutcome outcome = ExitWait.blockUntilExited(process, commandTimeout, time, false, interrupts);
    if (outcome == ExitWaitOutcome.INTERRUPTED) {
      interrupts.restore();
      throw new PrivilegedOutcomeUnknownException("Interrupted while running privileged command: " + command, interrupts.firstCaught()
          .orElse(null));
    }
    return exitValueOrTimedOut(process, command, outcome);
  }

  private static int awaitExit(Process process, List<String> command, Duration commandTimeout) {
    return awaitExit(process, command, commandTimeout, MONOTONIC);
  }

  private static int exitValueOrTimedOut(Process process, List<String> command, ExitWaitOutcome outcome) {
    if (outcome != ExitWaitOutcome.EXITED) {
      process.destroyForcibly();
      throw new PrivilegedOutcomeUnknownException("Privileged command timed out: " + command);
    }
    return process.exitValue();
  }
}
