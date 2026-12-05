package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.lang.invoke.MethodHandles;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LinuxSessionEndsPreloadTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final Duration CUT_SHORT = Duration.ofMillis(1);
  private static final String OWN_PACKAGE = "dev.marcinromanowski.warden.";

  @TempDir
  private Path scratchParameter;

  @Test
  void privilegedWaitOfTheUnloadLoadsNoWardenClassWhetherItEndsOrTimesOutOnceThePreloadRanAndTheLaunchUsedPrivilegedProcesses()
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path classes = scratch.resolve("wait.classes");
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "-XX:-UsePerfData", "-Xlog:class+load=info:file=" + classes, "-cp", System.getProperty("java.class.path"),
        LinuxSessionEndsPreloadTest.class.getName());

    SandboxExecResult result = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), LIMIT, command);
    List<String> lines = Files.readAllLines(classes);

    assertThat(result.output())
        .contains("waited exit 0", "timed out with " + PrivilegedOutcomeUnknownException.class.getName());
    assertThat(loadedBetween(lines, PrivilegedWaitStarted.class, PrivilegedWaitReturned.class))
        .isEmpty();
    assertThat(loadedBetween(lines, PrivilegedTimeoutStarted.class, PrivilegedTimeoutReturned.class))
        .isEmpty();
  }

  static void main(String[] arguments) throws Exception {
    LinuxSessionEnds.preload();
    MethodHandles.lookup()
        .ensureInitialized(PrivilegedProcesses.class);
    Process process = TestProcesses.start(List.of("/usr/bin/true"));
    MethodHandles.lookup()
        .ensureInitialized(PrivilegedWaitStarted.class);
    int exit = PrivilegedProcesses.awaitExitThroughInterrupts(process, List.of("/usr/bin/true"), LIMIT);
    MethodHandles.lookup()
        .ensureInitialized(PrivilegedWaitReturned.class);
    System.out.println("waited exit " + exit);
    List<String> lastingCommand = List.of("/bin/sleep", "30");
    Process lasting = TestProcesses.start(lastingCommand);
    Optional<RuntimeException> timedOut = Optional.empty();
    MethodHandles.lookup()
        .ensureInitialized(PrivilegedTimeoutStarted.class);
    try {
      PrivilegedProcesses.awaitExitThroughInterrupts(lasting, lastingCommand, CUT_SHORT);
    } catch (RuntimeException failed) {
      timedOut = Optional.of(failed);
    }
    MethodHandles.lookup()
        .ensureInitialized(PrivilegedTimeoutReturned.class);
    lasting.destroyForcibly();
    System.out.println(timedOut.map(failed -> "timed out with " + failed.getClass()
            .getName())
        .orElse("waited for the lasting process"));
  }

  private static List<String> loadedBetween(List<String> lines, Class<?> startMarker, Class<?> endMarker) {
    int start = indexOf(lines, startMarker);
    int end = indexOf(lines, endMarker);
    assertThat(List.of(start, end))
        .doesNotContain(-1);
    return lines.subList(start + 1, end)
        .stream()
        .filter(line -> line.contains(" " + OWN_PACKAGE))
        .toList();
  }

  private static int indexOf(List<String> lines, Class<?> marker) {
    for (int line = 0; line < lines.size(); line++) {
      if (lines.get(line)
          .contains(" " + marker.getName() + " ")) {
        return line;
      }
    }
    return -1;
  }
}
