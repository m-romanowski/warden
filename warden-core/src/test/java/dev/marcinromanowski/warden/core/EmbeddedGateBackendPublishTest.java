package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs({OS.MAC, OS.LINUX})
class EmbeddedGateBackendPublishTest {

  @TempDir
  private Path scratch;

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "plain  | exit 0              | pty.pid status",
      "typed  | read line           | ran-before-release pty.pid status",
      "killed | exec /bin/sleep 30  | killed-state pty.pid status"
  })
  void backendPutsEachFileItHandsToTheRowUnderItsNameOnlyByaRenameOfaWholeOne(String mode, String script, String published)
      throws Exception {
    Path root = Files.createDirectories(scratch.resolve("root"))
        .toRealPath();
    copy("embedded-gate-backend.py", root);
    copy("published-files-audit.py", scratch);
    Files.writeString(root.resolve("backend-observed"), "ready");
    Path report = scratch.resolve("report");
    List<String> argv = List.of("/usr/bin/python3", "-I", "-B", scratch.resolve("published-files-audit.py")
        .toString(), report.toString(), root.toString(), root.resolve("embedded-gate-backend.py")
        .toString(), root.toString(), mode, "/bin/sh", "-c", script);
    SandboxExecResult result = TestProcesses.run(argv);
    System.out.println("OBSERVED exit " + result.exitCode() + " output " + result.output() + " audit\n" + Files.readString(report));

    List<String> names = List.of(published.split(" "));
    List<String> writes = new ArrayList<>(List.of("write pty.out"));
    names.forEach(name -> writes.add("write " + name + ".next"));
    List<String> renames = names.stream()
        .map(name -> "rename " + name + ".next " + name)
        .toList();
    List<String> events = Files.readAllLines(report)
        .stream()
        .distinct()
        .toList();
    assertThat(events.stream()
        .filter(event -> event.startsWith("write "))
        .toList())
        .containsExactlyElementsOf(writes);
    assertThat(events.stream()
        .filter(event -> event.startsWith("rename "))
        .toList())
        .containsExactlyElementsOf(renames);
    for (String name : names) {
      assertThat(root.resolve(name))
          .isNotEmptyFile();
    }
  }

  private void copy(String name, Path directory) throws IOException {
    try (InputStream source = getClass()
        .getResourceAsStream("/unix-sockets/" + name)) {
      Files.copy(source, directory.resolve(name));
    }
  }
}
