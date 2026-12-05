package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltInheritedInputEnforcementTest {

  private static final String INPUT = "inherited-input-marker\n";
  private static final String READ_BY_NAME =
      """
      const fs = require('fs');
      process.stdout.write(fs.readFileSync(process.argv[1], 'utf8'));
      """;

  @Test
  void catUnderTheDecidedProfileReadsDescriptorHandedInForFileItCannotOpenByName(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path profile = profileFor(workspace, ServiceRoutes.workspaceRules(workspace));
    Path besideTheInput = besideTheInputFile();
    try {
      SandboxExecResult byName = TestProcesses.run(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), "/bin/cat",
          besideTheInput.toString()));
      SandboxExecResult handedIn = TestProcesses.run(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), "/bin/cat"),
          INPUT);

      assertThat(byName.exitCode())
          .isNotZero();
      assertThat(byName.output())
          .contains("Operation not permitted")
          .doesNotContain(INPUT);
      assertThat(handedIn)
          .isEqualTo(new SandboxExecResult(0, INPUT));
    } finally {
      Files.deleteIfExists(besideTheInput);
    }
  }

  @Test
  void nodeUnderTheDecidedProfileReadsDescriptorHandedInForFileItCannotOpenByName(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.installGrants(ServicePayloads.HOMEBREW));
    Path profile = profileFor(workspace, rules);
    Path besideTheInput = besideTheInputFile();
    try {
      SandboxExecResult byName = TestProcesses.run(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), TestPayloads.node(),
          "-e", READ_BY_NAME, besideTheInput.toString()));
      SandboxExecResult handedIn = TestProcesses.run(
          List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), TestPayloads.node(), "-e", "process.stdin.pipe(process.stdout)"),
          INPUT
      );

      assertThat(byName.exitCode())
          .isNotZero();
      assertThat(byName.output())
          .contains("EPERM")
          .doesNotContain(INPUT);
      assertThat(handedIn)
          .isEqualTo(new SandboxExecResult(0, INPUT));
    } finally {
      Files.deleteIfExists(besideTheInput);
    }
  }

  private static Path besideTheInputFile() throws IOException {
    return Files.writeString(Files.createTempFile("warden-test-input-", ".txt"), INPUT)
        .toRealPath();
  }

  private static Path profileFor(Path workspace, List<FilesystemRule> rules) throws IOException {
    return Files.writeString(workspace.resolve("inherited-input.sb"),
        SeatbeltProfiles.generate(rules, 9, Optional.empty(), SeatbeltServiceGrants.DECIDED));
  }
}
