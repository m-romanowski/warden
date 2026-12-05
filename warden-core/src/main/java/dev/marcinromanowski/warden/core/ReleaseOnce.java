package dev.marcinromanowski.warden.core;

final class ReleaseOnce {

  private Thread releasing;
  private boolean released;

  void run(Runnable release) {
    if (!claim()) {
      return;
    }
    try {
      release.run();
    } finally {
      synchronized (this) {
        releasing = null;
        notifyAll();
      }
    }
  }

  private synchronized boolean claim() {
    if (releasing == Thread.currentThread()) {
      return false;
    }
    boolean interrupted = false;
    while (releasing != null) {
      try {
        wait();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
    if (released) {
      return false;
    }
    released = true;
    releasing = Thread.currentThread();
    return true;
  }
}
