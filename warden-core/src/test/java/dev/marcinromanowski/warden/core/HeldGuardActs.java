package dev.marcinromanowski.warden.core;

import java.util.concurrent.CountDownLatch;

final class HeldGuardActs implements GuardActs {

  private final CountDownLatch acted;
  private final CountDownLatch released;

  HeldGuardActs(CountDownLatch acted, CountDownLatch released) {
    this.acted = acted;
    this.released = released;
  }

  @Override
  public Thread thread(String name, Runnable body) {
    return SandboxThreads.namedDaemonThread(name, body);
  }

  @Override
  public void acted() {
    acted.countDown();
    OutboxRig.await(released);
  }
}
