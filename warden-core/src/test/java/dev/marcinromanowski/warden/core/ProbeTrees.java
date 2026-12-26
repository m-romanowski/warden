package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

final class ProbeTrees {

  private ProbeTrees() {
  }

  static Thread endedAfter(Process probe, Duration limit) {
    return endedAfter(probe, limit, () -> {});
  }

  static Thread endedAfter(Process probe, Duration limit, Runnable beforeEnd) {
    return Thread.ofVirtual()
        .start(() -> {
          try {
            Thread.sleep(limit);
          } catch (InterruptedException ended) {
            return;
          }
          try {
            beforeEnd.run();
          } finally {
            end(probe);
          }
        });
  }

  static void end(Process probe) {
    probe.descendants()
        .forEach(ProcessHandle::destroyForcibly);
    probe.toHandle()
        .destroyForcibly();
    try {
      probe.waitFor(5, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
