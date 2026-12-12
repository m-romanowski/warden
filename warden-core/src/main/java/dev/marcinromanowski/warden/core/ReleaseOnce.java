package dev.marcinromanowski.warden.core;

import java.util.function.Supplier;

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

  <T> T runInTurn(Supplier<T> release) {
    awaitTurn();
    try {
      return release.get();
    } finally {
      synchronized (this) {
        releasing = null;
        notifyAll();
      }
    }
  }

  private synchronized void awaitTurn() {
    if (releasing == Thread.currentThread()) {
      throw new IllegalStateException("a release ran again inside itself on " + Thread.currentThread());
    }
    awaitNoOtherRelease();
    releasing = Thread.currentThread();
  }

  private void awaitNoOtherRelease() {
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
  }

  private synchronized boolean claim() {
    if (releasing == Thread.currentThread()) {
      return false;
    }
    awaitNoOtherRelease();
    if (released) {
      return false;
    }
    released = true;
    releasing = Thread.currentThread();
    return true;
  }
}
