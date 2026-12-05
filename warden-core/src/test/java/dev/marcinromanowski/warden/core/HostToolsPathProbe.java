package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.nio.file.Path;
import java.time.Duration;

final class HostToolsPathProbe {

  private HostToolsPathProbe() {
  }

  public static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[0]);
    String outcome;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.linux())
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > '" + root.resolve("payload-ran") + "'")
            .sandboxRoot(root)
            .workingDirectory(root.toFile())
            .logFile(root.resolveSibling(root.getFileName() + ".log")
                .toFile())
            .allowFilesystem(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE)
            .build())) {
      outcome = "ended=" + process.waitFor(Duration.ofSeconds(30)) + " exit=" + process.exitCode();
    } catch (RuntimeException refused) {
      outcome = "refused " + refused.getClass()
          .getSimpleName();
    }
    System.out.println("run " + outcome);
    System.out.flush();
    Runtime.getRuntime()
        .halt(0);
  }
}
