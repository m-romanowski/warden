package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltLogFileOutsideTheGrantsEnforcementTest {

  @Test
  void nodeStartsWhenTheLogFileLiesOutsideTheGrants(@TempDir Path workspaceParameter, @TempDir Path logHolder)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.installGrants(ServicePayloads.HOMEBREW));
    Path log = logHolder.toRealPath()
        .resolve("outside.log");

    ServiceRouteOutcome outcome = ServiceRoutes.launchLoggingTo(
        log,
        SeatbeltServiceGrants.DECIDED,
        workspace,
        rules,
        List.of(),
        ServiceRoutes.noEnvironment(),
        List.of(TestPayloads.node(), "-e", "console.log('started')")
    );

    assertThat(outcome.output())
        .contains("started");
  }
}
