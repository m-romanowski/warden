package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs({OS.MAC, OS.LINUX})
class TerminalResponseReaderTest {
  @Test
  void cursorRepliesRunOnlyTheFixedActionAndRestoreTheReadersTerminal(@TempDir Path root) throws Exception {
    for (String name : List.of("terminal-response-reader.py", "terminal-response-reader-check.py")) {
      try (var source = getClass()
          .getResourceAsStream("/unix-sockets/" + name)) {
        Files.copy(source, root.resolve(name));
      }
    }
    SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/python3", "-I",
        root.resolve("terminal-response-reader-check.py")
            .toString(), root.toString()));
    assertThat(result.exitCode())
        .isZero();
    assertThat(result.output())
        .contains("READER_PROTOCOL_AND_RESTORATION_OK");
  }
}
