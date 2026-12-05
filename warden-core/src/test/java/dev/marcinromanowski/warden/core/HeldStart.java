package dev.marcinromanowski.warden.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

record HeldStart(Process launcher, String sessionId, long outer, Path root) {

  static final String HELD = "held ";

  private static final Duration STOPPED_LIMIT = Duration.ofSeconds(20);
  private static final String DELAYER =
      """
      #include <unistd.h>

      int main(int argc, char **argv) {
        usleep(50000);
        execv(argv[1], argv + 1);
        return argc;
      }
      """;
  private static final String HOLDER =
      """
      #include <signal.h>
      #include <unistd.h>

      int main(int argc, char **argv) {
        raise(SIGSTOP);
        execv(argv[1], argv + 1);
        return argc;
      }
      """;

  static Path delayer(Path directory) throws IOException {
    return ServiceRoutes.compile(Files.createDirectories(directory), "delayer", DELAYER);
  }

  static Path holder(Path directory) throws IOException {
    return ServiceRoutes.compile(Files.createDirectories(directory), "holder", HOLDER);
  }

  static UnaryOperator<List<String>> through(Path holder) {
    return argv -> {
      List<String> held = new ArrayList<>(List.of(holder.toString()));
      held.addAll(argv);
      return held;
    };
  }

  static HeldStart of(Path scratch, Path root, Path holder, List<String> payload) throws IOException {
    List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), HeldStartProbe.class.getName(),
        "held", scratch.toString(), root.toString(), holder.toString()));
    command.addAll(payload);
    Process launcher = TestProcesses.start(command);
    List<String> printed = new ArrayList<>();
    BufferedReader lines = new BufferedReader(new InputStreamReader(launcher.getInputStream(), StandardCharsets.UTF_8));
    for (String line = lines.readLine(); line != null; line = lines.readLine()) {
      if (line.startsWith(HELD)) {
        String[] fields = line.split(" ");
        return new HeldStart(launcher, fields[1], Long.parseLong(fields[2]), root);
      }
      printed.add(line);
    }
    throw new IllegalStateException("the launcher held no start: " + printed);
  }

  static void awaitStopped(long pid) {
    long deadline = System.nanoTime() + STOPPED_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      String state = stateOf(pid);
      if (state.equals("T")) {
        return;
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(1));
    }
    throw new IllegalStateException("pid " + pid + " did not stop, its state is " + stateOf(pid));
  }

  static String stateOf(long pid) {
    try {
      String stat = Files.readString(Path.of("/proc", String.valueOf(pid), "stat"));
      return String.valueOf(stat.charAt(stat.lastIndexOf(')') + 2));
    } catch (IOException gone) {
      return "gone";
    }
  }

  static boolean runs(long pid) {
    String state = stateOf(pid);
    return !state.equals("gone") && !state.equals("Z") && !state.equals("X");
  }

  static void resume(long pid) throws IOException {
    DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/bin/kill", "-CONT", String.valueOf(pid))));
  }

  void killTheLauncher() throws InterruptedException {
    launcher.destroyForcibly();
    if (!launcher.waitFor(20, TimeUnit.SECONDS)) {
      throw new IllegalStateException("the launcher outlived its kill");
    }
  }

  boolean outerEndsWithin(Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    while (runs(outer)) {
      if (System.nanoTime() - deadline >= 0) {
        return false;
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
    }
    return true;
  }

  List<Long> left() throws IOException {
    List<Long> left = new ArrayList<>();
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        String name = entry.getFileName()
            .toString();
        String commandLine = commandLineOf(entry);
        if (name.matches("[0-9]+") && commandLine.contains(root.toString()) && runs(Long.parseLong(name))) {
          left.add(Long.parseLong(name));
        }
      }
    }
    return left;
  }

  void endWhatIsLeft() throws IOException {
    for (long pid : left()) {
      ProcessHandle.of(pid)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
  }

  private static String commandLineOf(Path process) {
    try {
      return Files.readString(process.resolve("cmdline"), StandardCharsets.ISO_8859_1);
    } catch (IOException gone) {
      return "";
    }
  }
}
