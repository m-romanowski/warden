package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

final class HeldStartProbe {

  private static final Duration UNTIL_KILLED = Duration.ofSeconds(120);

  private HeldStartProbe() {
  }

  static void main(String[] arguments) {
    Path root = Path.of(arguments[2]);
    Path holder = Path.of(arguments[3]);
    List<String> payload = Arrays.asList(arguments)
        .subList(4, arguments.length);
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.started(outer -> {
      HeldStart.awaitStopped(outer.pid());
      System.out.println(HeldStart.HELD + host[0].sessionId() + " " + outer.pid());
      System.out.flush();
      SandboxedPayloadRows.pause(UNTIL_KILLED);
    })
        .startingThrough(HeldStart.through(holder));
    new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host[0])
        .launch(request(root, payload));
  }

  static SandboxLaunchRequest request(Path root, List<String> payload) {
    return request(root, payload, SandboxTimeouts.defaults());
  }

  static SandboxLaunchRequest request(Path root, List<String> payload, SandboxTimeouts timeouts) {
    return SandboxLaunchRequest.command(payload)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolveSibling(root.getFileName() + ".log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
        .timeouts(timeouts)
        .build();
  }
}
