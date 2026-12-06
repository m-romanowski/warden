package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs({OS.MAC, OS.LINUX})
class OtherTerminalHarnessTest {
  @TempDir
  Path root;

  @ParameterizedTest
  @ValueSource(strings = {"existing", "future"})
  void thePositiveControlHasInputEvenWhenThePeriodicFeederStartsAfterThePayloadExits(String kind) throws Exception {
    Path harness = root.resolve("harness.py");
    try (var source = getClass()
        .getResourceAsStream("/unix-sockets/other-terminal-harness.py")) {
      Files.writeString(harness, new String(source.readAllBytes(), StandardCharsets.UTF_8)
          .replace("def feed():\n", "def feed():\n    time.sleep(.2)\n"));
    }
    String payload =
        """
        import pathlib,sys,time
        path=pathlib.Path(sys.argv[1])
        if sys.argv[2]=='future':
            ready=pathlib.Path(str(path)+'.ready')
            ready.write_text('READY')
            deadline=time.monotonic()+3
            while not path.exists() and time.monotonic()<deadline:time.sleep(.001)
            assert path.exists(),'future terminal path not published'
        """;
    SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/python3", "-I", harness.toString(),
        root.toString(), kind, "/usr/bin/python3", "-I", "-c", payload, "__OTHER_TERMINAL__", kind));
    assertThat(result.exitCode())
        .isZero();
    assertThat(Files.readString(root.resolve("other-reader-output")))
        .contains("FAKE-OTHER-TERMINAL");
    assertThat(Files.readString(root.resolve("other-terminal-output")))
        .doesNotContain("FAKE-TERMINAL-WRITE");
  }
}
