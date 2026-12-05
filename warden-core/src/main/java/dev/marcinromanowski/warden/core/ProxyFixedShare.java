package dev.marcinromanowski.warden.core;

enum ProxyFixedShare {
  MAC_OS(26, 6),
  LINUX(72, 12);

  private final long descriptors;
  private final long threads;

  ProxyFixedShare(long descriptors, long threads) {
    this.descriptors = descriptors;
    this.threads = threads;
  }

  long descriptors() {
    return descriptors;
  }

  long threads() {
    return threads;
  }
}
