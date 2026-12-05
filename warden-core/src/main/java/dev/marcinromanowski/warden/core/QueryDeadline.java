package dev.marcinromanowski.warden.core;

final class QueryDeadline {

  static final ScopedValue<Long> FIXED = ScopedValue.newInstance();

  private QueryDeadline() {
  }

  static long fixedOr(long askedNanos, long timeoutNanos) {
    return FIXED.orElse(askedNanos + timeoutNanos);
  }
}
