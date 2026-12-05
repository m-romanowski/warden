package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DescriptorExhaustionHostTest {

  private static final Duration CHILD_LIMIT = Duration.ofSeconds(60);

  @TempDir
  private Path scratch;
  private Path sessions;

  @BeforeEach
  void openTheStubSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-exhaustion-");
  }

  @AfterEach
  void removeTheStubSessionsDirectory() throws IOException {
    List<Path> tree;
    try (Stream<Path> walked = Files.walk(sessions)) {
      tree = walked.sorted(Comparator.reverseOrder())
          .toList();
    }
    for (Path entry : tree) {
      Files.deleteIfExists(entry);
    }
  }

  @Test
  void endOfTheSessionIsReadThroughItsPidfdWhileTheJvmHasNoDescriptorLeft() throws IOException {
    assertThat(resultOf("reads"))
        .isEqualTo("result exhausted=true isAlive=false waitFor=true exitCode=Optional[0] initGone=true");
  }

  @Test
  void closeWhoseEndIsNeverReadThrowsTheUnconfirmedEndWhileTheJvmHasNoDescriptorLeft() throws IOException {
    assertThat(resultOf("verdict"))
        .isEqualTo("result exhausted=true closed=SandboxEndUnconfirmedException");
  }

  @Test
  void forcedDestroyReachesItsTargetWhileTheJvmHasNoDescriptorLeft() throws IOException {
    assertThat(resultOf("kill"))
        .isEqualTo("result exhausted=true forced=returned killed=true");
  }

  private String resultOf(String mode) throws IOException {
    String java = Path.of(System.getProperty("java.home"), "bin", "java")
        .toString();
    List<String> command = List.of("/bin/sh", "-c", "ulimit -n 1024 && exec \"$0\" -XX:-MaxFDLimit --enable-native-access=ALL-UNNAMED"
        + " -cp \"$1\" \"$2\" \"$3\" \"$4\" \"$5\"",
        java, System.getProperty("java.class.path"), DescriptorExhaustionHostProbe.class.getName(), mode, scratch.toString(),
        sessions.toString());
    SandboxExecResult child = TestProcesses.completed(TestProcesses.start(command), CHILD_LIMIT, command);
    System.out.println(child.output());
    return child.output()
        .lines()
        .filter(line -> line.startsWith("result "))
        .findFirst()
        .orElse("no result, exit " + child.exitCode() + ": " + child.output());
  }
}
