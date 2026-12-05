package dev.marcinromanowski.warden.core;

import java.time.Duration;

final class UnboundedWait {

  static final Duration FROM = Duration.ofNanos(Long.MAX_VALUE / 2);

  private UnboundedWait() {
  }
}
