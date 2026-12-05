package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

final class SessionSweepRaceProbe {

  private SessionSweepRaceProbe() {
  }

  static void main(String[] arguments) throws InterruptedException {
    int[] reclaimed = {0};
    Path sessions = Path.of(arguments[0]);
    Path stop = Path.of(arguments[1]);
    while (!Files.exists(stop)) {
      BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(), () -> {
      }), report -> {
        if (report.startsWith("reclaimed")) {
          reclaimed[0]++;
        } else {
          System.out.println(report);
        }
      });
      Thread.sleep(Duration.ofMillis(1));
    }
    System.out.println("done reclaimed=" + reclaimed[0]);
  }
}
