package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class TestProcessesDyldTest {

  private static final String PROTECTION_ON = "System Integrity Protection status: enabled.\n";
  private static final String PROTECTION_OFF = "System Integrity Protection status: disabled.\n";
  private static final String DYLD_PRINTER =
      """
      #include <stdio.h>
      #include <stdlib.h>
      int main(void) {
        const char *value = getenv("DYLD_FALLBACK_LIBRARY_PATH");
        printf("dyld=%s\\n", value ? value : "(unset)");
        return 0;
      }
      """;

  @Test
  void passesDyldVariablesToCommandOutsideSystemIntegrityProtection(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path printer = ServiceRoutes.compile(scratch, "dyld-printer", DYLD_PRINTER);
    List<String> command = List.of(printer.toString());
    Process process = TestProcesses.start(command, scratch, Map.of("DYLD_FALLBACK_LIBRARY_PATH", scratch.toString()));

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "dyld=" + scratch + "\n"));
  }

  @Test
  void protectedCommandDropsDyldVariablesItselfExactlyWhenSystemIntegrityProtectionIsOn(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String protection = TestProcesses.run(List.of("/usr/bin/csrutil", "status"))
        .output();
    List<String> command = List.of("/usr/bin/env");
    Process process = TestProcesses.start(command, scratch, Map.of("DYLD_FALLBACK_LIBRARY_PATH", scratch.toString()));

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(protection)
        .isIn(PROTECTION_ON, PROTECTION_OFF);
    if (protection.equals(PROTECTION_ON)) {
      assertThat(result.output())
          .doesNotContain("DYLD_FALLBACK_LIBRARY_PATH");
    } else {
      assertThat(result.output())
          .contains("DYLD_FALLBACK_LIBRARY_PATH=" + scratch + "\n");
    }
  }
}
