package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxProxyEnvironmentTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(20);

  @Test
  void pointsBothSpellingsOfTheProxyVariablesAtTheInSandboxBridge(@TempDir Path tempDirParameter)
      throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/env")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      String bridge = "http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT;
      assertThat(output.lines())
          .contains(
              "HTTP_PROXY=" + bridge,
              "HTTPS_PROXY=" + bridge,
              "http_proxy=" + bridge,
              "https_proxy=" + bridge
          );
    }
  }
}
