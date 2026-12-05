package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltShellSelectionEnforcementTest {

  private static final Path SELECTED_SHELL = Path.of("/private/var/select/sh");
  private static final Path SIBLING = Path.of("/private/var/select/developer_dir");

  @Test
  void shellPayloadsLogHoldsOnlyWhatThePayloadWrote(@TempDir Path scratch) throws IOException {
    assertThat(logOf(scratch, "echo payload-wrote-this"))
        .isEqualTo("payload-wrote-this\n");
  }

  @Test
  void payloadReadsWhichShellTheHostSelectedAndNothingElseOfThatDirectory(@TempDir Path scratch) throws IOException {
    String log = logOf(scratch, "/usr/bin/readlink " + SELECTED_SHELL + "; echo selected=$?; /usr/bin/readlink " + SIBLING
        + "; echo sibling=$?; /bin/ls " + SELECTED_SHELL.getParent() + "; echo listed=$?; /usr/bin/stat -f %z " + SIBLING
        + "; echo stat=$?");

    assertThat(log)
        .contains(Files.readSymbolicLink(SELECTED_SHELL) + "\nselected=0")
        .contains("sibling=1")
        .doesNotContain(String.valueOf(Files.readSymbolicLink(SIBLING)))
        .contains("listed=1")
        .contains("stat=1");
  }

  private static String logOf(Path scratchParameter, String script) throws IOException {
    Path workspace = Files.createDirectories(scratchParameter.toRealPath()
        .resolve("root"));
    Path log = scratchParameter.toRealPath()
        .resolve("launch.log");
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(List.of("/bin/sh", "-c", script))
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile());
    ServiceRoutes.workspaceRules(workspace)
        .forEach(builder::filesystemRule);
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(builder.build())) {
      assertThat(process.waitFor(Duration.ofSeconds(30)))
          .isTrue();
    }
    return Files.readString(log);
  }
}
