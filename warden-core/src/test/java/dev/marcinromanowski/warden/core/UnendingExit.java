package dev.marcinromanowski.warden.core;

import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

final class UnendingExit implements BackendExit {

  final AtomicInteger kills = new AtomicInteger();
  private final BooleanSupplier ended;

  UnendingExit(BooleanSupplier ended) {
    this.ended = ended;
  }

  @Override
  public long pid() {
    return 4444;
  }

  @Override
  public boolean ended() {
    return ended.getAsBoolean();
  }

  @Override
  public void signal(BackendSignal signal) {
    if (signal == BackendSignal.KILL) {
      kills.incrementAndGet();
    }
  }

  @Override
  public OptionalInt exitStatus() {
    return OptionalInt.empty();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return Stream.of();
  }
}
