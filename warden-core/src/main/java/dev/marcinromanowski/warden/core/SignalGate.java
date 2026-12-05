package dev.marcinromanowski.warden.core;

final class SignalGate {

  private volatile boolean killing;

  void term(Runnable signal) {
    if (killing) {
      return;
    }
    synchronized (this) {
      if (!killing) {
        signal.run();
      }
    }
  }

  void killing() {
    killing = true;
    awaitTheTermUnderWay();
  }

  private synchronized void awaitTheTermUnderWay() {
  }
}
