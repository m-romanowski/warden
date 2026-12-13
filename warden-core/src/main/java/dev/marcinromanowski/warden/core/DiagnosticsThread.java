package dev.marcinromanowski.warden.core;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.function.Function;

final class DiagnosticsThread {

  static final int BOUND = 1000;

  private static final ScopedValue<Boolean> HELPER = ScopedValue.newInstance();
  private static final DiagnosticsThread OF_THIS_LOADER = new DiagnosticsThread(
      task -> SandboxThreads.namedDaemonThread("warden-diagnostics", task));

  private final Function<Runnable, Thread> threads;
  private final Deque<Runnable> queue = new ArrayDeque<>();
  private boolean draining;

  DiagnosticsThread(Function<Runnable, Thread> threads) {
    this.threads = Preconditions.nonNull(threads, "threads");
  }

  static DiagnosticsThread ofThisLoader() {
    return OF_THIS_LOADER;
  }

  static boolean onHelperThread() {
    return HELPER.isBound();
  }

  Runnable helper(Runnable body) {
    Preconditions.nonNull(body, "body");
    return () -> ScopedValue.where(HELPER, Boolean.TRUE)
        .run(() -> {
          try {
            body.run();
          } catch (Throwable failure) {
            fail(failure);
          }
        });
  }

  void fail(Throwable failure) {
    Preconditions.nonNull(failure, "failure");
    deliver(() -> LaunchCleanup.throwIfPresent(failure));
  }

  private void deliver(Runnable task) {
    synchronized (this) {
      if (queue.size() >= BOUND) {
        return;
      }
      queue.addLast(task);
      if (draining) {
        return;
      }
      draining = true;
    }
    try {
      threads.apply(this::drain)
          .start();
    } catch (Throwable unstarted) {
      synchronized (this) {
        draining = false;
      }
      throw unstarted;
    }
  }

  private void drain() {
    while (true) {
      Runnable next;
      synchronized (this) {
        next = queue.pollFirst();
        if (next == null) {
          draining = false;
          return;
        }
      }
      UnattendedDiagnostics.handToThread(next);
    }
  }
}
