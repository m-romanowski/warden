package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.LINUX)
class AppArmorSessionPolicyInstallCheckTest {

  @Test
  void acceptsTheHelperOnlyRootCanRewrite() {
    assertThat(AppArmorSessionPolicy.rootOwnedAndOnlyRootWritable(AppArmorSessionPolicy.POLICY_HELPER))
        .isEmpty();
  }

  @Test
  void acceptsTheInstalledHelperThisReleaseGeneratesPolicyFor() {
    assertThat(AppArmorSessionPolicy.contractMismatch(AppArmorSessionPolicy.POLICY_HELPER))
        .isEmpty();
  }

  @Test
  void refusesTheRootOwnedHelperAnyoneElseCanWrite() {
    assertThat(AppArmorSessionPolicy.rootOwnedAndOnlyRootWritable(Path.of("/tmp")))
        .hasValueSatisfying(problem -> assertThat(problem)
            .contains("writable by a group or by everyone")
        );
  }
}
