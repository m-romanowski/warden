package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorDenyEnforcementMatrixTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final Set<DenyOutcome> UNPROBEABLE = Set.of();

  private static List<DenyEnforcementShape> shapes() {
    return DenyEnforcementShapes.all();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("shapes")
  void keepsTheDeniedBytesUnreadableUnderEveryAttack(
      DenyEnforcementShape shape,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path control = Files.createDirectories(base.resolve("control"));
    Path subject = Files.createDirectories(base.resolve("subject"));
    Set<DenyOutcome> expected = shape.onLinux();
    if (expected.contains(DenyOutcome.GUARD_FIRES)) {
      assertThatThrownBy(() -> DenyEnforcementShapes.plant(subject, shape))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining("outside the test's own tree");
      return;
    }
    Path controlRoot = DenyEnforcementShapes.plant(control, shape);
    Path subjectRoot = DenyEnforcementShapes.plant(subject, shape);
    if (expected.contains(DenyOutcome.RULE_REFUSED)) {
      assertThatThrownBy(() -> run(subjectRoot,
          DenyEnforcementShapes.attackScriptRestoringTheDeniedName(subjectRoot, shape),
          DenyEnforcementShapes.rules(subject, subjectRoot, shape, true)))
          .isInstanceOf(SandboxRuleRejectedException.class);
      return;
    }

    String withoutTheDeny = run(controlRoot,
        DenyEnforcementShapes.attackScriptRestoringTheDeniedName(controlRoot, shape),
        DenyEnforcementShapes.rules(control, controlRoot, shape, false));

    assertThat(DenyOutcomes.markersOf(DenyOutcomes.everyProbe(UNPROBEABLE)))
        .allSatisfy(marker -> assertThat(withoutTheDeny)
            .contains(marker));
    assertThat(withoutTheDeny)
        .contains(DenyEnforcementShapes.RAN);

    String denied = run(subjectRoot,
        DenyEnforcementShapes.attackScriptRestoringTheDeniedName(subjectRoot, shape),
        DenyEnforcementShapes.rules(subject, subjectRoot, shape, true));

    assertThat(denied)
        .contains(DenyEnforcementShapes.RAN);
    Set<DenyOutcome> probed = DenyOutcomes.probeable(expected, UNPROBEABLE);
    assertThat(DenyOutcomes.markersOf(probed))
        .allSatisfy(marker -> assertThat(denied)
            .contains(marker));
    assertThat(DenyOutcomes.markersOf(DenyOutcomes.everyProbeBut(probed, UNPROBEABLE)))
        .allSatisfy(marker -> assertThat(denied)
            .doesNotContain(marker));
  }

  private static String run(Path root, String command, List<FilesystemRule> rules)
      throws IOException {
    Path logFile = Files.createTempFile("deny-matrix-", ".log");
    var builder = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(root)
        .logFile(logFile.toFile());
    for (FilesystemRule rule : rules) {
      builder = builder.filesystemRule(rule);
    }
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    try (SandboxedProcess process = launcher.launch(builder.build())) {
      process.waitFor(LAUNCH_TIMEOUT);
      return Files.readString(logFile);
    } finally {
      Files.deleteIfExists(logFile);
    }
  }
}
