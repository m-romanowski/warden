package dev.marcinromanowski.warden.examples.simple;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.core.OsSandboxedProcessLauncher;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

public final class Main {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(20);

  private Main() {
  }

  public static void main(String[] args) throws IOException {
    Path workspace = Files.createTempDirectory("warden-example-simple-")
        .toRealPath();
    Path allowedFile = workspace.resolve("allowed.txt");
    Path deniedFile = workspace.resolve("denied.txt");
    Files.writeString(allowedFile, "hello from a file the sandbox allows reading");
    Files.writeString(deniedFile, "TOP-SECRET - the sandbox should deny reading this");
    Path logFile = workspace.resolve("output.log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "echo '--- allowed file ---'; cat " + allowedFile
            + "; echo; echo '--- denied file ---'; cat " + deniedFile
    )
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.deny(RulePath.literal(deniedFile), "example: denied file", AccessKind.READ))
        .filesystemRule(
            FilesystemRule.allow(
                RulePath.tree(workspace), "example: everything inside the workspace", AccessKind.READ, AccessKind.WRITE
            )
        )
        .build();

    System.out.println("Launching a sandboxed shell in " + workspace + " ...");
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(hostTools())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      if (!finished) {
        System.out.println("Sandboxed process did not finish in time.");
        return;
      }
      System.out.println(Files.readString(logFile));
      System.out.println("(the second cat should have failed - the deny rule blocked it)");
    }
  }

  static HostTools hostTools() {
    if (System.getProperty("os.name")
        .startsWith("Mac")) {
      return MacOsHostTools.builder()
          .sandboxExec(Path.of("/usr/bin/sandbox-exec"))
          .netstat(Path.of("/usr/sbin/netstat"))
          .build();
    }
    return LinuxHostTools.builder()
        .sudo(Path.of("/usr/bin/sudo"))
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .build();
  }
}
