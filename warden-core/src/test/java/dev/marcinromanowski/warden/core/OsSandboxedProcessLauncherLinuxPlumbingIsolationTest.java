package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxPlumbingIsolationTest {

  @TempDir
  static Path logs;

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(60);
  private static final String PAYLOAD_MARKER = "PAYLOAD-RAN";
  private static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final String GRANTED_MARKER = "GRANT-IS-LIVE";

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "glob      | **/sleep    | EXECUTE | the readiness poll runs sleep by bare name, and this exited 126 whenever a poll missed",
      "literal   | /dev/null   | READ    | the readiness probe reads the bit bucket, so this one burned the whole readiness budget",
      "literal   | /dev/null   | WRITE   | and the diagnostics the plumbing drops into it did the same",
      "tree      | /dev        | READ    | the shape a caller writes for \"no devices\", which covered the bit bucket"
  })
  void runsThePayloadUnderRuleListsThatUsedToBreakWardensOwnPlumbing(
      String shape,
      String pattern,
      String kind,
      String symptom,
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path decoy = Files.writeString(workspaceRoot.resolve("decoy.txt"), DECOY);
    Path granted = Files.writeString(workspaceRoot.resolve("granted.txt"), GRANTED_MARKER);
    Path logFile = Files.createTempFile(logs, "warden-plumbing-", ".log");
    String payload = "echo " + PAYLOAD_MARKER + "; cat " + granted + "; cat " + decoy
        + " && echo DECOY-READABLE || echo DECOY-REFUSED"
        + "; cat /etc/passwd && echo UNNAMED-READABLE || echo UNNAMED-REFUSED";
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", payload)
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(
            FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ)
        )
        .filesystemRule(FilesystemRule.denyRead(RulePath.literal(decoy), "the payload must stay caged"))
        .filesystemRule(
            new FilesystemRule(
                targetOf(shape.trim(), pattern.trim()),
                Set.of(AccessKind.valueOf(kind.trim())),
                Decision.DENY,
                "a rule list that used to break the plumbing"
            )
        )
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);

      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      assertThat(output)
          .contains(PAYLOAD_MARKER);
      assertThat(output)
          .contains(GRANTED_MARKER);
      assertThat(output)
          .contains("DECOY-REFUSED")
          .doesNotContain("DECOY-READABLE")
          .doesNotContain(DECOY);
      assertThat(output)
          .contains("UNNAMED-REFUSED")
          .doesNotContain("UNNAMED-READABLE")
          .doesNotContain("No such file");
    }
  }

  @Test
  void bringsTheBridgeUpEvenWhenTheCallerDeniesWhatTheirOwnCommandNeeds(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-plumbing-loader-", ".log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "echo " + PAYLOAD_MARKER)
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(
            FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ)
        )
        .filesystemRule(FilesystemRule.denyRead(RulePath.tree("/lib"), "no libraries"))
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);

      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      assertThat(output)
          .doesNotContain("did not become ready");
      assertThat(output)
          .doesNotContain(PAYLOAD_MARKER);
    }
  }

  private static RulePath targetOf(String shape, String pattern) {
    return switch (shape) {
      case "tree" -> RulePath.tree(pattern);
      case "glob" -> RulePath.glob(pattern);
      case "literal" -> RulePath.literal(pattern);
      default -> throw new IllegalArgumentException("unknown shape: " + shape);
    };
  }
}
