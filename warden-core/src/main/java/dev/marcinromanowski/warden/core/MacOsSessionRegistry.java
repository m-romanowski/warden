package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxShuttingDownException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

final class MacOsSessionRegistry {

  static final String HOOK_THREAD = "warden-shutdown";
  static final String WORKER_THREAD = "warden-shutdown-close";

  private static final MacOsSessionRegistry OF_THIS_LOADER = new MacOsSessionRegistry(ShutdownHooks.ofTheRuntime());

  private final ShutdownHooks hooks;
  private final Set<MacOsShutdownEntry> entries = new LinkedHashSet<>();
  private Thread hook;
  private boolean shuttingDown;

  MacOsSessionRegistry(ShutdownHooks hooks) {
    this.hooks = Preconditions.nonNull(hooks, "hooks");
  }

  static MacOsSessionRegistry ofThisLoader() {
    return OF_THIS_LOADER;
  }

  synchronized void enterTheHostStart(MacOsShutdownEntry entry) {
    Preconditions.nonNull(entry, "entry");
    if (shuttingDown) {
      throw refused();
    }
    if (entries.isEmpty()) {
      Thread added = Thread.ofPlatform()
          .name(HOOK_THREAD)
          .unstarted(this::closeAtShutdown);
      try {
        hooks.add()
            .accept(added);
      } catch (IllegalStateException shutdownBegan) {
        shuttingDown = true;
        throw refused();
      }
      hook = added;
    }
    entries.add(entry);
  }

  synchronized void leave(MacOsShutdownEntry entry) {
    if (!entries.remove(entry) || !entries.isEmpty()) {
      return;
    }
    Thread removed = hook;
    hook = null;
    try {
      hooks.remove()
          .accept(removed);
    } catch (IllegalStateException _) {
      return;
    }
  }

  private void closeAtShutdown() {
    final long entered = System.nanoTime();
    List<MacOsShutdownEntry> copied;
    synchronized (this) {
      shuttingDown = true;
      copied = new ArrayList<>(entries);
    }
    CountDownLatch returned = new CountDownLatch(copied.size());
    Duration wait = Duration.ZERO;
    for (MacOsShutdownEntry entry : copied) {
      wait = longer(wait, entry.shutdownWait());
      startWorker(entry, returned);
    }
    awaitUninterruptibly(returned, entered + wait.toNanos());
  }

  private static void startWorker(MacOsShutdownEntry entry, CountDownLatch returned) {
    try {
      SandboxThreads.namedDaemonThread(WORKER_THREAD, () -> {
        try {
          entry.closeAtShutdown();
        } finally {
          returned.countDown();
        }
      })
          .start();
    } catch (RuntimeException | OutOfMemoryError unstarted) {
      returned.countDown();
    }
  }

  private static void awaitUninterruptibly(CountDownLatch returned, long deadlineNanos) {
    boolean interrupted = false;
    long remaining = deadlineNanos - System.nanoTime();
    while (remaining > 0) {
      try {
        if (returned.await(remaining, TimeUnit.NANOSECONDS)) {
          break;
        }
      } catch (InterruptedException _) {
        interrupted = true;
      }
      remaining = deadlineNanos - System.nanoTime();
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static SandboxShuttingDownException refused() {
    return new SandboxShuttingDownException("warden refused the launch because this JVM began to shut down, so no payload"
        + " started");
  }

  private static Duration longer(Duration first, Duration second) {
    return first.compareTo(second) >= 0 ? first : second;
  }
}
