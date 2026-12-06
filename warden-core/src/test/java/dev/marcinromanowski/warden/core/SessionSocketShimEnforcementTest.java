package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketShimEnforcementTest {
  @TempDir
  Path temporary;

  @Test
  void perlHashSeedDebugCannotWriteBeforeTheNativePayloadStarts() throws Exception {
    var result = ServiceRoutes.launch(temporary.toRealPath(), ServiceRoutes.workspaceRules(temporary.toRealPath()),
        List.of(), Map.of("PERL_HASH_SEED_DEBUG", "1"), List.of("/usr/bin/true"));
    assertThat(result.exitCode())
        .contains(0);
    assertThat(result.output())
        .isEmpty();
  }

  @Test
  void dyldControlsMeasureTheRecognizedLoaderVariableAndTheUnknownPrefixTogether() throws Exception {
    Path workspace = temporary.toRealPath();
    Path probe = ServiceRoutes.compile(workspace, "dyld-environment",
        """
        #include <stdio.h>
        #include <stdlib.h>
        int main(void) {
          const char *path = getenv("DYLD_LIBRARY_PATH");
          const char *fake = getenv("DYLD_WARDEN_PROBE");
          printf("PATH=%s FAKE=%s\\n", path ? path : "ABSENT", fake ? fake : "ABSENT");
          return 0;
        }
        """);
    Map<String, String> environment = Map.of("DYLD_WARDEN_PROBE", "KEPT", "DYLD_LIBRARY_PATH", "/nonexistent/warden-dyld");
    String direct = run(List.of(probe.toString()), workspace, environment);
    String sandboxExec = run(List.of("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", probe.toString()),
        workspace, environment);
    assertThat(direct)
        .contains("PATH=/nonexistent/warden-dyld FAKE=KEPT");
    var result = ServiceRoutes.launch(workspace, ServiceRoutes.workspaceRules(workspace), List.of(), environment,
        List.of(probe.toString()));
    assertThat(result.exitCode())
        .contains(0);
    System.out.println("DYLD direct=" + direct.strip() + " sandbox-exec=" + sandboxExec.strip()
        + " shim=" + result.output()
        .strip());
    assertThat(result.output())
        .isEqualTo(sandboxExec);
  }

  private static String run(List<String> command, Path directory, Map<String, String> environment) throws Exception {
    Process process = TestProcesses.start(command, directory, environment);
    try {
      assertThat(process.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
      return new String(process.getInputStream()
          .readAllBytes(), StandardCharsets.UTF_8);
    } finally {
      process.destroyForcibly();
    }
  }
}
