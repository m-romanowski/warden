package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

final class EmbeddedReleasedLaunchProbe {

  static final String RELEASED = "released ";

  private EmbeddedReleasedLaunchProbe() {
  }

  static void main(String[] arguments) throws Exception {
    Path root = Files.createDirectories(Path.of(arguments[0]))
        .toRealPath();
    String token = arguments[1];
    String backend = arguments[2];
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {});
    SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(LinuxEmbeddedGateEnforcementTest.embeddedRequest(root, backend, SandboxedPayloadRows.forkingSleepers(token))
            .build());
    System.out.println(RELEASED + host.sessionId());
    System.out.flush();
    process.waitFor(Duration.ofMinutes(5));
  }
}
