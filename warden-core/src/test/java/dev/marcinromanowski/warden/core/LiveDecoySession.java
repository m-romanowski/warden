package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

record LiveDecoySession(SandboxedProcess process, CapturingLaunchHost host, Path log) {

  private static final Duration DENIED_WINDOW = Duration.ofSeconds(5);

  String id() {
    return host.sessionId();
  }

  int abandonOnceDenied() throws IOException {
    BwrapSessionReleaseEnforcementTest.awaitLine(log, "decoy-denied");
    BwrapSessionStore.abandon(host.session());
    return Files.readAllLines(log)
        .size();
  }

  boolean deniedThroughout(int mark) throws IOException {
    SandboxedPayloadRows.pause(DENIED_WINDOW);
    List<String> lines = Files.readAllLines(log);
    List<String> after = lines.subList(Math.min(mark, lines.size()), lines.size());
    return after.contains("decoy-denied") && !after.contains("decoy-read");
  }
}
