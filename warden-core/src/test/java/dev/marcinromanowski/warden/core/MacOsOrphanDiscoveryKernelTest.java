package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsOrphanDiscoveryKernelTest {
  @Test
  void originalParentIdentitiesRecoverDirectOrphansButLeaveTheUnobservedGenerationUnknown(
      @TempDir Path temporary
  ) throws Exception {
    for (String name : List.of("capability.c", "identity.pl", "measure.py")) {
      try (var source = getClass()
          .getResourceAsStream("/unix-sockets/orphan-discovery/" + name)) {
        Files.copy(source, temporary.resolve(name));
      }
    }
    SandboxExecResult result = TestProcesses.run(List.of("/opt/homebrew/bin/python3", "-I",
        temporary.resolve("measure.py")
            .toString(), "--samples", "3"));
    System.out.println(result.output());
    assertThat(result.exitCode())
        .isZero();
    assertThat(result.output())
        .contains("\"identity_bytes\": 56", "\"new_audit_session\": -1", "\"new_audit_session_errno\": 1")
        .contains("\"matches_known_root\": true", "\"matches_known_root\": false", "\"middle_gone\": true")
        .contains("\"leaf_current_ppid\": 1");
    assertThat(Files.readString(temporary.resolve("result.json")))
        .contains("\"depth\": 1", "\"depth\": 2");
  }
}
