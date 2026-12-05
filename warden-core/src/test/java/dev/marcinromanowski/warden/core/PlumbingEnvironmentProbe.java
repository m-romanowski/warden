package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;

final class PlumbingEnvironmentProbe {

  private PlumbingEnvironmentProbe() {
  }

  static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[0]);
    String[] inherited = Arrays.copyOfRange(arguments, 1, arguments.length);
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {},
        SeamedCaptureLaunchHost.started(_ -> {}))
        .launch(PlumbingEnvironmentEnforcementTest.request(root, Map.of(), "/bin/sleep 0.2", Optional.empty(), inherited))) {
      process.waitFor(Duration.ofSeconds(30));
      System.out.println("run exit=" + process.exitCode());
    }
  }
}
