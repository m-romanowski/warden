package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

final class LauncherTerminalProbe {

  private LauncherTerminalProbe() {
  }

  static void main(String[] arguments) throws IOException {
    Path scratch = Path.of(arguments[0]);
    Path probe = Path.of(arguments[1]);
    System.out.println("launcher on its terminal");
    List<FilesystemRule> runnable = List.of(FilesystemRule.allow(RulePath.literal(probe), "launcher terminal row: the probe",
        AccessKind.READ, AccessKind.EXECUTE));
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), _ -> {})
        .launch(SandboxedPayloadRows.request(scratch, "root", List.of(probe.toString()), 0, runnable))) {
      process.waitFor(Duration.ofSeconds(8));
    }
    System.out.println("launcher done");
  }
}
