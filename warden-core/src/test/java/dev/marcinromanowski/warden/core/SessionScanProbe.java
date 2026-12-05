package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

final class SessionScanProbe {

  private SessionScanProbe() {
  }

  static void main(String[] arguments) throws IOException {
    switch (arguments[0]) {
      case "scan" -> scanOnly();
      case "launch-kill-close" -> launchKillClose(Path.of(arguments[1]));
      case "sweep" -> sweep();
      case "launch-end-halt" -> launchEndHalt(Path.of(arguments[1]));
      case "launch-close" -> launchClose(Path.of(arguments[1]));
      case "held-after-load" -> heldAfterLoad(Path.of(arguments[1]));
      default -> throw new IllegalArgumentException(arguments[0]);
    }
  }

  private static void scanOnly() {
    long started = System.nanoTime();
    SandboxEndScanOutcome why = SessionProcesses.onThisHost()
        .scan(AppArmorSessionProfileNames.forNewSession()
            .sessionId());
    System.out.println("ms=" + Duration.ofNanos(System.nanoTime() - started)
        .toMillis());
    String reason = why.reason();
    System.out.println("why=" + (reason.isEmpty() ? "empty" : reason));
  }

  private static void launchKillClose(Path scratch) throws IOException {
    CapturingLaunchHost host = new CapturingLaunchHost();
    BwrapSandboxedProcessLauncher launcher =
        new BwrapSandboxedProcessLauncher(TestHostTools.linux(), report -> System.out.println("report " + report), host);
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root", List.of("/bin/sh", "-c", "sleep 300"), 0);
    SandboxedProcess process = launcher.launch(request);
    process.destroyForcibly();
    System.out.println("waited " + process.waitFor(Duration.ofSeconds(10)));
    process.close();
    System.out.println("closed " + host.sessionId());
  }

  private static void launchEndHalt(Path scratch) throws IOException {
    CapturingLaunchHost host = new CapturingLaunchHost();
    SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), report -> System.out.println("report " + report),
        host)
        .launch(SandboxedPayloadRows.request(scratch, "ended", List.of("/bin/true"), 0));
    System.out.println("waited " + process.waitFor(Duration.ofSeconds(30)));
    System.out.println("abandoned " + host.sessionId());
    System.out.flush();
    Runtime.getRuntime()
        .halt(0);
  }

  private static void launchClose(Path scratch) throws IOException {
    CapturingLaunchHost host = new CapturingLaunchHost();
    SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), report -> System.out.println("report " + report),
        host)
        .launch(SandboxedPayloadRows.request(scratch, "closed", List.of("/bin/true"), 0));
    System.out.println("waited " + process.waitFor(Duration.ofSeconds(30)));
    process.close();
    System.out.println("closed " + host.sessionId());
  }

  private static void heldAfterLoad(Path scratch) throws IOException {
    new BwrapSandboxedProcessLauncher(TestHostTools.linux(), report -> System.out.println("report " + report), new HeldAfterLoadHost())
        .launch(SandboxedPayloadRows.request(scratch, "held", List.of("/bin/true"), 0));
  }

  private static void sweep() {
    BwrapSessionStore.sweep(report -> System.out.println("report " + report), TestHostTools.SUDO);
  }
}
