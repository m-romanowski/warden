package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BwrapNetworkBridgeScriptTest {

  private static final BwrapSessionPaths SESSION_PATHS =
      new BwrapSessionPaths(Path.of("/var/lib/warden/sessions/abc"), true);
  private static final BwrapSessionPaths SESSION_PATHS_WITHOUT_CONTROL_PLANE =
      new BwrapSessionPaths(Path.of("/var/lib/warden/sessions/abc"), false);
  private static final Path SOCAT = Path.of("/opt/vendored/socat");
  private static final String SHELL = "/bin/sh";

  @Test
  void namesSocatByAbsolutePathSoTheSandboxDoesNotResolveItFromPath() {
    String script = BwrapNetworkBridgeScript.generate(SESSION_PATHS, SOCAT, Optional.of(4096));

    assertThat(script)
        .contains(SOCAT.toString())
        .doesNotContain("\nsocat ")
        .doesNotContain(" socat ");
  }

  @Test
  void runsTheSocatThatLivesUnderThePathContainingSpaces(@TempDir Path tempDirParameter) throws IOException {
    Path tools = tempDirParameter.resolve("my tools");
    Files.createDirectories(tools);
    Path socat = tools.resolve("socat stub");
    Files.writeString(socat, "#!/bin/sh\nexit 0\n");
    Files.setPosixFilePermissions(socat, PosixFilePermissions.fromString("rwx------"));
    Path sessionDirectory = tempDirParameter.resolve("my session");
    Files.createDirectories(sessionDirectory);
    BwrapSessionPaths sessionPaths = new BwrapSessionPaths(sessionDirectory, false);
    Files.createSymbolicLink(sessionPaths.payloadShell(), Path.of(SHELL));
    Path spacedProgram = tools.resolve("print it");
    Files.writeString(spacedProgram, "#!/bin/sh\nfor a in \"$@\"; do printf '[%s]' \"$a\"; done\n");
    Files.setPosixFilePermissions(spacedProgram, PosixFilePermissions.fromString("rwx------"));
    Path script = tempDirParameter.resolve("bridge.sh");
    Files.writeString(script, BwrapNetworkBridgeScript.generate(sessionPaths, socat, Optional.empty()));

    assertThat(Files.readAllLines(script))
        .anySatisfy(line -> assertThat(line.strip())
            .startsWith("exec '" + sessionPaths.payloadShell() + "' -c ")
        );

    SandboxExecResult result = TestProcesses.run(
        List.of(SHELL, script.toString(), spacedProgram.toString(), "one two", "", "three")
    );

    assertThat(result.output())
        .contains("[one two][][three]");
    assertThat(result)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }
}
