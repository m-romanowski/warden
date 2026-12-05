package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.time.Duration;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

final class BwrapSessionSweeps {

  private final Duration retryInterval;
  private final BiConsumer<Consumer<String>, Path> sweep;
  private boolean swept;
  private boolean running;
  private long endedNanos;

  BwrapSessionSweeps(Duration retryInterval, BiConsumer<Consumer<String>, Path> sweep) {
    this.retryInterval = retryInterval;
    this.sweep = sweep;
  }

  void onOpen(Consumer<String> diagnostics, Path sudo) {
    if (claimFirst()) {
      try {
        sweep.accept(diagnostics, sudo);
      } finally {
        ended();
      }
      return;
    }
    if (claimRetry()) {
      SandboxThreads.namedDaemonThread("warden-sandbox-session-sweep", () -> {
        try {
          UnattendedDiagnostics.handToThread(() -> sweep.accept(new UnattendedDiagnostics(diagnostics), sudo));
        } finally {
          ended();
        }
      })
          .start();
    }
  }

  private synchronized boolean claimFirst() {
    if (swept) {
      return false;
    }
    swept = true;
    running = true;
    return true;
  }

  private synchronized boolean claimRetry() {
    if (running || System.nanoTime() - endedNanos < retryInterval.toNanos()) {
      return false;
    }
    running = true;
    return true;
  }

  private synchronized void ended() {
    running = false;
    endedNanos = System.nanoTime();
  }
}
