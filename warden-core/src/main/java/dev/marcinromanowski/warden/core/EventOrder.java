package dev.marcinromanowski.warden.core;

import java.util.concurrent.atomic.AtomicLong;

final class EventOrder {

  private static final AtomicLong LAST = new AtomicLong();

  private EventOrder() {
  }

  static long next() {
    return LAST.incrementAndGet();
  }
}
