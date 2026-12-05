package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltKeychainServiceEnforcementTest {

  private static final String SECURITY_SERVER = "com.apple.SecurityServer";
  private static final String LOOKUP_PROBE =
      """
      #include <mach/mach.h>
      #include <servers/bootstrap.h>
      #include <stdio.h>

      int main(void) {
        mach_port_t service = MACH_PORT_NULL;
        kern_return_t result = bootstrap_look_up(bootstrap_port, "com.apple.SecurityServer", &service);
        printf("lookup=%d success=%d\\n", result, result == KERN_SUCCESS);
        if (service != MACH_PORT_NULL) {
          mach_port_deallocate(mach_task_self(), service);
        }
        return result == KERN_SUCCESS ? 0 : 1;
      }
      """;

  private ServiceAccess previousAccess;
  private String previousExtraServices;

  @BeforeEach
  void rememberProfileSettings() {
    previousAccess = SeatbeltProfileGenerator.serviceAccess;
    previousExtraServices = SeatbeltProfileGenerator.withExtraServices;
  }

  @AfterEach
  void restoreProfileSettings() {
    SeatbeltProfileGenerator.serviceAccess = previousAccess;
    SeatbeltProfileGenerator.withExtraServices = previousExtraServices;
  }

  @Test
  void theKeychainServiceIsNotReachableUnderTheAllowlist(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "keychain-service-lookup", LOOKUP_PROBE);

    SandboxExecResult control = TestProcesses.run(List.of(probe.toString()));
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withExtraServices = null;
    Outcome sandboxed =
        ServiceRoutes.launch(
            scratch,
            ServiceRoutes.workspaceRules(scratch),
            List.of(),
            Map.of(),
            List.of(probe.toString()));

    assertThat(control).hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(control.output()).contains("success=1");
    assertThat(sandboxed.exitCode()).contains(1);
    assertThat(sandboxed.output())
        .contains("success=0")
        .doesNotContain(SECURITY_SERVER + " success=1");
  }
}
