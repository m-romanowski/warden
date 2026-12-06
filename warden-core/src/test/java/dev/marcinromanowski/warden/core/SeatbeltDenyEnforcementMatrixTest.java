package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltDenyEnforcementMatrixTest {

  private static final Set<DenyOutcome> UNPROBEABLE_FOR_WANT_OF_A_LOCK_TOOL_ON_THIS_PLATFORM =
      Set.of(DenyOutcome.LOCK_TAKEN, DenyOutcome.SHARED_LOCK_TAKEN, DenyOutcome.FREE_LOCK_TAKEN_AS_POSITIVE_CONTROL);

  private static List<DenyEnforcementShape> shapes() {
    return DenyEnforcementShapes.all();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("shapes")
  void keepsTheDeniedBytesUnreadableUnderEveryAttack(
      DenyEnforcementShape shape,
      @TempDir Path raw
  ) throws IOException, InterruptedException {
    Path base = raw.toRealPath();
    Path control = Files.createDirectories(base.resolve("control"));
    Path subject = Files.createDirectories(base.resolve("subject"));
    Set<DenyOutcome> expected = shape.onMac();
    if (expected.contains(DenyOutcome.GUARD_FIRES)) {
      assertThatThrownBy(() -> DenyEnforcementShapes.plant(subject, shape))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining("outside the test's own tree");
      return;
    }
    Path controlRoot = DenyEnforcementShapes.plant(control, shape);
    Path subjectRoot = DenyEnforcementShapes.plant(subject, shape);
    if (expected.contains(DenyOutcome.RULE_REFUSED)) {
      assertThatThrownBy(() -> profileFor(
          SeatbeltDenyMatrixRules.rules(subject, subjectRoot, shape, true)))
          .isInstanceOf(SandboxRuleRejectedException.class);
      return;
    }

    String withoutTheDeny = run(base, controlRoot,
        SeatbeltDenyMatrixRules.rules(control, controlRoot, shape, false), shape);

    assertThat(DenyOutcomes.markersOf(DenyOutcomes.everyProbe(UNPROBEABLE_FOR_WANT_OF_A_LOCK_TOOL_ON_THIS_PLATFORM)))
        .allSatisfy(marker -> assertThat(withoutTheDeny)
            .contains(marker));
    assertThat(withoutTheDeny)
        .contains(DenyEnforcementShapes.RAN);

    String denied = run(base, subjectRoot,
        SeatbeltDenyMatrixRules.rules(subject, subjectRoot, shape, true), shape);

    assertThat(denied)
        .contains(DenyEnforcementShapes.RAN);
    Set<DenyOutcome> probed = DenyOutcomes.probeable(expected, UNPROBEABLE_FOR_WANT_OF_A_LOCK_TOOL_ON_THIS_PLATFORM);
    assertThat(DenyOutcomes.markersOf(probed))
        .allSatisfy(marker -> assertThat(denied)
            .contains(marker));
    assertThat(DenyOutcomes.markersOf(DenyOutcomes.everyProbeBut(probed, UNPROBEABLE_FOR_WANT_OF_A_LOCK_TOOL_ON_THIS_PLATFORM)))
        .allSatisfy(marker -> assertThat(denied)
            .doesNotContain(marker));
  }

  private static String profileFor(List<FilesystemRule> rules) {
    return SeatbeltProfiles.generate(rules, 1080, Optional.empty(), SeatbeltServiceGrants.DECIDED);
  }

  private static String run(
      Path base,
      Path root,
      List<FilesystemRule> rules,
      DenyEnforcementShape shape
  ) throws IOException, InterruptedException {
    Path profile = Files.createTempFile(base, "seatbelt-matrix-", ".sb");
    Files.writeString(profile, profileFor(rules));
    Process process = TestProcesses.start(List.of(
        "/usr/bin/sandbox-exec", "-f", profile.toString(),
        "/bin/sh", "-c", DenyEnforcementShapes.attackScriptRestoringTheDeniedName(root, shape)
    ));
    String out;
    try (InputStream stream = process.getInputStream()) {
      out = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
    }
    process.waitFor(30, TimeUnit.SECONDS);
    return out;
  }
}
