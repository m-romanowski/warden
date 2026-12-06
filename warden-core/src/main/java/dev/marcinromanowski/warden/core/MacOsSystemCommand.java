package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class MacOsSystemCommand {

  private MacOsSystemCommand() {}

  static String output(List<String> command) {
    return output(command, builder -> {
      ProcessStartPolicy.refuseWhereForbidden(MacOsSystemCommand.class, command);
      return builder.start();
    });
  }

  static String output(List<String> command, SystemCommandStarter starter) {
    Process process = null;
    try {
      ProcessBuilder builder = EmptyEnvironment.builderFor(command)
          .redirectErrorStream(true);
      builder.environment()
          .put("LC_ALL", "C");
      process = starter.start(builder);
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
      Process running = process;
      FutureTask<String> reader = new FutureTask<>(() -> readOutput(running));
      Thread.ofVirtual()
          .start(reader);
      String output;
      try {
        output = reader.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        if (!process.waitFor(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) {
          throw new TimeoutException();
        }
      } catch (TimeoutException failure) {
        throw new SandboxEstablishmentException("macOS session directory command timed out: " + command.getFirst(), failure);
      } catch (ExecutionException failure) {
        if (failure.getCause() instanceof RuntimeException refused) {
          throw refused;
        }
        throw new SandboxEstablishmentException("Failed to read macOS session directory command output", failure.getCause());
      } finally {
        reader.cancel(true);
      }
      if (process.exitValue() != 0) {
        throw new SandboxEstablishmentException("macOS session directory command refused (exit " + process.exitValue()
            + "): " + command.getFirst() + ": " + output);
      }
      return output;
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Failed to run macOS session directory command " + command.getFirst(), failure);
    } catch (InterruptedException failure) {
      Thread.currentThread()
          .interrupt();
      throw new SandboxEstablishmentException("macOS session directory command interrupted", failure);
    } finally {
      if (process != null && process.isAlive()) {
        process.destroyForcibly();
      }
    }
  }

  private static String readOutput(Process process) throws IOException {
    try (var input = process.getInputStream()) {
      byte[] bytes = input.readNBytes(65_537);
      if (bytes.length > 65_536) {
        throw new SandboxEstablishmentException("macOS session directory command output exceeded its bound");
      }
      return new String(bytes, StandardCharsets.UTF_8)
          .strip();
    }
  }

}
