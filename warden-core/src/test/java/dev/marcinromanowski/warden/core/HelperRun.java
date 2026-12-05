package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

record HelperRun(int exit, List<String> out, List<String> err, Duration elapsed) {

  static final String DECIDER = "warden-unload-decider: ";

  static StartedHelperRun start(Path directory, List<String> command, String standardInput) throws IOException {
    String name = UUID.randomUUID()
        .toString();
    Path input = Files.writeString(directory.resolve(name + ".in"), standardInput);
    Path errors = directory.resolve(name + ".err");
    List<String> separated = new ArrayList<>(List.of("/bin/sh", "-c", "exec \"$@\" 2> \"$0\"", errors.toString()));
    separated.addAll(command);
    long started = System.nanoTime();
    return new StartedHelperRun(TestProcesses.start(separated, input.toFile()), errors, started, separated);
  }

  static HelperRun finished(StartedHelperRun run, Duration limit) {
    SandboxExecResult result = TestProcesses.completed(run.process(), limit, run.command());
    Duration elapsed = Duration.ofNanos(System.nanoTime() - run.startedNanos());
    try {
      List<String> err = Files.exists(run.errors()) ? Files.readAllLines(run.errors()) : List.of();
      return new HelperRun(result.exitCode(), result.output()
          .lines()
          .toList(), err, elapsed);
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  String decider() {
    return err.stream()
        .filter(line -> line.startsWith(DECIDER))
        .reduce((first, second) -> second)
        .map(line -> line.substring(DECIDER.length()))
        .orElse("none");
  }
}
