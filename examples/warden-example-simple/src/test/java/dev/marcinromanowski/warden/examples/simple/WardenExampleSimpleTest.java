package dev.marcinromanowski.warden.examples.simple;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.core.OsSandboxedProcessLauncher;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class WardenExampleSimpleTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(20);
  private static final String SECTION_SEPARATOR = "---SEP---";

  @Test
  void allowedFileIsReadableAndDeniedFileIsNot(@TempDir Path workspaceParameter) throws IOException {
    assertAllowedAndDeniedFiles(workspaceParameter.toRealPath());
  }

  @Test
  void allowAndDenyStillHoldWhenTheWorkspacePathContainsSpaces(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath()
        .resolve("my project");
    Files.createDirectories(workspace);

    assertAllowedAndDeniedFiles(workspace);
  }

  private void assertAllowedAndDeniedFiles(Path workspace) throws IOException {
    Path allowedFile = workspace.resolve("allowed.txt");
    Path deniedFile = workspace.resolve("denied.txt");
    Files.writeString(allowedFile, "hello from an allowed file");
    Files.writeString(deniedFile, "TOP-SECRET");
    Path logFile = workspace.resolve("output.log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "ls '" + workspace + "' 2>&1; echo " + SECTION_SEPARATOR + "; cat '" + allowedFile + "' 2>&1; echo " + SECTION_SEPARATOR
            + "; cat '" + deniedFile + "' 2>&1"
    )
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.deny(RulePath.literal(deniedFile), "test: denied file", AccessKind.READ))
        .filesystemRule(FilesystemRule.allow(
            RulePath.tree(workspace),
            "test: everything inside the workspace",
            AccessKind.READ,
            AccessKind.WRITE
        ))
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(Main.hostTools())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      String[] sections = output.split(SECTION_SEPARATOR, 3);
      assertThat(sections)
          .hasSize(3);
      assertThat(sections[0])
          .contains("allowed.txt");
      assertThat(sections[1])
          .contains("hello from an allowed file");
      assertThat(sections[2])
          .doesNotContain("TOP-SECRET");
    }
  }
}
