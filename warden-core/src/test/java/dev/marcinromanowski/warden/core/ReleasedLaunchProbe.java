package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.nio.file.Path;
import java.time.Duration;

final class ReleasedLaunchProbe {

  static final String RELEASED = "released ";

  private ReleasedLaunchProbe() {
  }

  static void main(String[] arguments) throws Exception {
    Path scratch = Path.of(arguments[0]);
    String token = arguments[1];
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {});
    SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(SandboxedPayloadRows.request(scratch, "released", SandboxedPayloadRows.forkingSleepers(token), 0));
    System.out.println(RELEASED + host.sessionId());
    System.out.flush();
    process.waitFor(Duration.ofMinutes(5));
  }
}
