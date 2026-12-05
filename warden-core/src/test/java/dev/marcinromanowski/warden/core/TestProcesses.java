package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import dev.marcinromanowski.warden.kernelguard.KernelTools;
import java.io.File;
import java.io.IOException;
import java.lang.ProcessBuilder.Redirect;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

final class TestProcesses {

  private static final Duration COMMAND_TIMEOUT = Duration.ofSeconds(10);
  private static final Pattern LAMBDA = Pattern.compile("^lambda\\$(.+)\\$\\d+$");

  private TestProcesses() {
  }

  static SandboxExecResult run(List<String> command) throws IOException {
    return run(command, "");
  }

  static SandboxExecResult run(List<String> command, String standardInput) throws IOException {
    Process process = start(command);
    try (var sink = process.getOutputStream()) {
      sink.write(standardInput.getBytes(StandardCharsets.UTF_8));
    }
    boolean finished = awaitTermination(process);
    if (!finished) {
      process.destroyForcibly();
      throw new AssertionError("command did not complete in time: " + command);
    }
    String output = new String(
        process.getInputStream()
            .readAllBytes(),
        StandardCharsets.UTF_8
    );
    return new SandboxExecResult(process.exitValue(), output);
  }

  static Process start(List<String> command) throws IOException {
    return start(command, Redirect.PIPE);
  }

  static Process start(List<String> command, File standardInput) throws IOException {
    return start(command, Redirect.from(standardInput));
  }

  static Process start(List<String> command, Path workingDirectory, Map<String, String> environment)
      throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelWork());
    ProcessBuilder builder = new ProcessBuilder(command)
        .directory(workingDirectory.toFile())
        .redirectErrorStream(true);
    builder.environment()
        .putAll(environment);
    return builder.start();
  }

  private static Process start(List<String> command, Redirect standardInput) throws IOException {
    refuseKernelToolsOutsideKernelEnvironment(command, KernelEnvironment.permitsKernelWork());
    return new ProcessBuilder(command)
        .redirectErrorStream(true)
        .redirectInput(standardInput)
        .start();
  }

  static void refuseKernelToolsOutsideKernelEnvironment(List<String> command, boolean permitted) {
    if (permitted) {
      return;
    }
    Optional<String> tool = command.stream()
        .map(KernelTools::namedIn)
        .flatMap(Optional::stream)
        .findFirst();
    if (tool.isPresent()) {
      throw new IllegalStateException("TestProcesses refuses " + tool.get() + " started from " + startSite() + ": "
          + KernelTools.NAMES + " start only in a provisioned guest or on a GitHub-hosted runner");
    }
  }

  private static String startSite() {
    return StackWalker.getInstance()
        .walk(frames -> frames.filter(frame -> !frame.getClassName()
                .equals(TestProcesses.class.getName()))
            .findFirst()
            .map(frame -> frame.getClassName()
                .substring(frame.getClassName()
                    .lastIndexOf('.') + 1) + "." + LAMBDA.matcher(frame.getMethodName())
                .replaceAll("$1"))
            .orElse("an unknown caller"));
  }

  private static boolean awaitTermination(Process process) {
    try {
      return process.waitFor(COMMAND_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
  }
}
