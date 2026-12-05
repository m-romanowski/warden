package dev.marcinromanowski.warden.core;

import java.util.concurrent.Executors;

final class SandboxThreads {

  private SandboxThreads() {
  }

  static Thread namedDaemonThread(String threadName, Runnable runnable) {
    Thread thread = Executors.defaultThreadFactory()
        .newThread(Preconditions.nonNull(runnable, "runnable"));
    thread.setName(Preconditions.nonBlank(threadName, "threadName"));
    thread.setDaemon(true);
    return thread;
  }
}
