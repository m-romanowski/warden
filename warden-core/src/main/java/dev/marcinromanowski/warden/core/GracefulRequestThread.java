package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

final class GracefulRequestThread {

  private final String name;
  private Thread running;
  private volatile Throwable failure;

  GracefulRequestThread(String name) {
    this.name = name;
  }

  synchronized void askUnlessAsking(Consumer<Consumer<Runnable>> ask) {
    if (running != null && running.isAlive()) {
      return;
    }
    ask.accept(rest -> running = Thread.ofPlatform()
        .daemon()
        .name(name)
        .start(() -> runCarrying(rest)));
  }

  synchronized void stop() {
    if (running != null) {
      running.interrupt();
      joinUninterruptibly(running);
      running = null;
    }
    Throwable carried = failure;
    failure = null;
    LaunchCleanup.throwIfPresent(carried);
  }

  private void runCarrying(Runnable rest) {
    try {
      rest.run();
    } catch (Throwable thrown) {
      failure = LaunchCleanup.carried(failure, thrown);
    }
  }

  private static void joinUninterruptibly(Thread thread) {
    boolean interrupted = false;
    while (true) {
      try {
        thread.join();
        break;
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
