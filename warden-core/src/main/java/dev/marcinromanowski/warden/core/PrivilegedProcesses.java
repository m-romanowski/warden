package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.LongSupplier;

final class PrivilegedProcesses {

  private PrivilegedProcesses() {
  }

  static final String NON_INTERACTIVE = "-n";
  private static final LongSupplier MONOTONIC = System::nanoTime;

  static PrivilegedExit exitThroughInterrupts(
      Path sudo,
      List<String> command,
      String standardInput,
      SandboxTimeouts timeouts,
      Function<List<String>, Process> starter
  ) {
    boolean interrupted = Thread.interrupted();
    try {
      return runPrivileged(sudo, command, standardInput, timeouts, starter);
    } finally {
      if (interrupted || Thread.interrupted()) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private static PrivilegedExit runPrivileged(
      Path sudo,
      List<String> command,
      String standardInput,
      SandboxTimeouts timeouts,
      Function<List<String>, Process> starter
  ) {
    List<String> withSudo = new ArrayList<>();
    withSudo.add(Preconditions.nonNull(sudo, "sudo")
        .toString());
    withSudo.add(NON_INTERACTIVE);
    withSudo.addAll(Preconditions.nonNull(command, "command"));
    Preconditions.nonNull(standardInput, "standardInput");
    Process process = starter.apply(withSudo);
    PrivilegedCommandOutputDrain drain = PrivilegedCommandOutputDrain.start(process);
    PrivilegedCommandInput input = PrivilegedCommandInput.start(process, standardInput);
    int exitCode = awaitExitThroughInterrupts(process, withSudo, timeouts.privilegedCommand());
    String output = drain.await(timeouts.privilegedOutputDrain());
    Optional<IOException> brokenInput = input.brokenAfter(timeouts.privilegedOutputDrain());
    if (exitCode == 0 && brokenInput.isPresent()) {
      throw new SandboxEstablishmentException("Privileged command ended with 0 without taking its whole input: " + withSudo
          + " output: " + output, brokenInput.get());
    }
    return new PrivilegedExit(withSudo, exitCode, output, brokenInput);
  }

  static void requireSuccess(PrivilegedExit exit) {
    if (exit.code() != 0) {
      throw exit.failure();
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

  static int awaitExitThroughInterrupts(Process process, List<String> command, Duration commandTimeout) {
    return awaitExitThroughInterrupts(process, command, commandTimeout, MONOTONIC);
  }

  static int awaitExitThroughInterrupts(Process process, List<String> command, Duration commandTimeout, LongSupplier time) {
    InterruptRecord interrupts = new InterruptRecord();
    interrupts.takeTheThreadsFlag();
    try {
      return exitValueOrTimedOut(process, command,
          ExitWait.blockUntilExited(BackendExit.of(process), commandTimeout, time, true, interrupts));
    } finally {
      interrupts.restore();
    }
  }

  private static int exitValueOrTimedOut(Process process, List<String> command, ExitWaitOutcome outcome) {
    if (outcome != ExitWaitOutcome.EXITED) {
      process.toHandle()
          .destroyForcibly();
      throw new PrivilegedOutcomeUnknownException("Privileged command timed out: " + command);
    }
    return process.exitValue();
  }
}
