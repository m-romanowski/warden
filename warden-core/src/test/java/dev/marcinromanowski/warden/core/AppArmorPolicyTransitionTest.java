package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorPolicyTransitionTest {

  private static final String BODY = "  #include <abstractions/base>\n  /** r,\n";

  @Test
  void transitionsOnThePayloadShellAloneIntoTheStackCarryingTheCallersProfile() throws IOException {
    String sessionId = UUID.randomUUID()
        .toString()
        .replace("-", "");
    List<String> policy = dumpedPolicy(sessionId);
    List<String> transitions = policy.stream()
        .filter(line -> line.contains(" -> "))
        .map(String::strip)
        .toList();
    String stack = "warden-bwrap-" + sessionId
        + "//&warden-unpriv-" + sessionId
        + "//&warden-sandbox-" + sessionId;

    assertThat(String.join("\n", policy))
        .contains(" -> ");
    assertThat(transitions.stream()
        .filter(line -> line.contains("/payload-shell "))
        .toList())
        .hasSize(2)
        .allSatisfy(line -> assertThat(line)
            .startsWith("px ")
            .endsWith("-> " + stack + ",")
        );
    assertThat(transitions)
        .filteredOn(line -> line.contains(stack))
        .hasSize(2);
  }

  @Test
  void refusesToDumpThePolicyForAnythingButOneSessionId() throws IOException {
    assumeTrue(Files.isExecutable(AppArmorSessionPolicy.POLICY_HELPER), "not executable: " + AppArmorSessionPolicy.POLICY_HELPER);

    SandboxExecResult refused = TestProcesses.run(
        List.of("sudo", AppArmorSessionPolicy.POLICY_HELPER.toString(), "dump", "../../etc/passwd")
    );

    assertThat(refused)
        .matches(outcome -> outcome.exitCode() != 0);
  }

  private static List<String> dumpedPolicy(String sessionId) throws IOException {
    assumeTrue(Files.isExecutable(AppArmorSessionPolicy.POLICY_HELPER), "not executable: " + AppArmorSessionPolicy.POLICY_HELPER);

    SandboxExecResult dumped = TestProcesses.run(
        List.of("sudo", AppArmorSessionPolicy.POLICY_HELPER.toString(), "dump", sessionId),
        BODY
    );

    assertThat(dumped)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    return dumped.output()
        .lines()
        .toList();
  }
}
