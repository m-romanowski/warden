package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.function.LongFunction;

final class PidResolution {

  private static volatile LongFunction<Optional<ProcessHandle>> resolver = ProcessHandle::of;

  private PidResolution() {
  }

  static Optional<ProcessHandle> handleOf(long pid) {
    return resolver.apply(pid);
  }

  static void resolveThrough(LongFunction<Optional<ProcessHandle>> next) {
    resolver = Preconditions.nonNull(next, "resolver");
  }
}
