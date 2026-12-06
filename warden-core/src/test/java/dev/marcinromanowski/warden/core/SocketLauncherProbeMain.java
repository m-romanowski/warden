package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.UnaryOperator;

final class SocketLauncherProbeMain {

  private SocketLauncherProbeMain() {
  }

  public static void main(String[] args) throws Exception {
    Path root = Path.of(args[0]);
    Path probe = Path.of(args[1]);
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(SessionSocketRearrangementEnforcementTest.PYTHON,
            "-I", "-c", "import os,time\nprint(os.environ['WARDEN_SOCKET_DIR'],flush=True)\ntime.sleep(30)")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolve("child.log")
            .toFile());
    SessionSocketRearrangementEnforcementTest.rules(root, probe)
        .forEach(builder::filesystemRule);
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, root.resolve("one/two"),
        UnaryOperator.identity());
    SandboxedProcess process = launcher.launch(builder.build());
    Files.writeString(root.resolve("signals/payload"), Long.toString(process.pid()));
    Thread.sleep(60_000);
  }

}
