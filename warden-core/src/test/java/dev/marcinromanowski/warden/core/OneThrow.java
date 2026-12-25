package dev.marcinromanowski.warden.core;

import java.util.concurrent.atomic.AtomicBoolean;

final class OneThrow {

  static final String WORDS = "FAKE-DECOY-NOT-REAL-throw";

  private final ThrowsAt place;
  private final AtomicBoolean thrown = new AtomicBoolean();

  OneThrow(ThrowsAt place) {
    this.place = place;
  }

  void reached(ThrowsAt here) {
    if (here == place && thrown.compareAndSet(false, true)) {
      throw new IllegalStateException(WORDS);
    }
  }
}
