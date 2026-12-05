package dev.marcinromanowski.warden.examples.opencode;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.core.OsSandboxedProcessLauncher;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;

public final class Main {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final String OPENCODE_PATH_FLAG = "--opencode-path";

  private Main() {
  }

  public static void main(String[] args) throws IOException {
    Path opencodeExecutable = resolveOpencodeExecutable(args)
        .toRealPath();
    Path workspace = Files.createTempDirectory("warden-example-opencode-")
        .toRealPath();
    Path logFile = workspace.resolve("output.log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(opencodeExecutable.toString(), "--version")
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.denyRead(RulePath.glob("**/.env*"), "example: never let a credential file be read"))
        .filesystemRule(FilesystemRule.denyRead(RulePath.glob("**/id_rsa*"), "example: never let an SSH private key be read"))
        .filesystemRule(
            FilesystemRule.allow(
                RulePath.literal(opencodeExecutable),
                "example: the backend binary this launch runs",
                AccessKind.READ,
                AccessKind.EXECUTE
            )
        )
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(workspace), "example: the workspace OpenCode operates on"))
        .networkRule(NetworkRule.allowHost("api.example.com", "example: an LLM provider host"))
        .build();

    System.out.println("Launching a sandboxed OpenCode (" + opencodeExecutable + ") in " + workspace + " ...");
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
    }
  }

  private static Path resolveOpencodeExecutable(String[] args) {
    Optional<String> explicitPath = explicitOpencodePath(args);
    return explicitPath.map(Path::of)
        .orElseGet(() -> resolveFromPath("opencode")
            .orElseThrow(() -> new IllegalStateException(
                "opencode not found on PATH and no " + OPENCODE_PATH_FLAG + " argument was given -"
                    + " install OpenCode from https://opencode.ai or pass " + OPENCODE_PATH_FLAG
                    + " <path>."
            )));
  }

  private static Optional<String> explicitOpencodePath(String[] args) {
    for (int index = 0; index < args.length - 1; index++) {
      if (OPENCODE_PATH_FLAG.equals(args[index])) {
        return Optional.of(args[index + 1]);
      }
    }
    return Optional.empty();
  }

  private static Optional<Path> resolveFromPath(String name) {
    String pathValue = System.getenv("PATH");
    if (pathValue == null || pathValue.isBlank()) {
      return Optional.empty();
    }
    for (String entry : pathValue.split(File.pathSeparator)) {
      if (entry.isBlank()) {
        continue;
      }
      Path candidate = Path.of(entry)
          .resolve(name)
          .toAbsolutePath()
          .normalize();
      if (Files.isExecutable(candidate)) {
        return Optional.of(candidate);
      }
    }
    return Optional.empty();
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
