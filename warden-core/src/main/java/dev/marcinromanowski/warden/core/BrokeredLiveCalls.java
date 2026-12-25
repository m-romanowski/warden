package dev.marcinromanowski.warden.core;

final class BrokeredLiveCalls {

  private final int limit;
  private int live;

  BrokeredLiveCalls(int limit) {
    if (limit < 1) {
      throw new IllegalArgumentException("a brokered upstream takes at least one live call");
    }
    this.limit = limit;
  }

  synchronized boolean tryStart() {
    if (live >= limit) {
      return false;
    }
    live++;
    return true;
  }

  synchronized void enter() {
    live++;
  }

  synchronized void ended() {
    if (live == 0) {
      throw new IllegalStateException("a brokered call ended that never started");
    }
    live--;
  }

  synchronized int live() {
    return live;
  }
}
