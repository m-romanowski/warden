package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.stream.Stream;

final class ProcessDoubleHandle implements ProcessHandle {

  private final LongSupplier pid;
  private final BooleanSupplier alive;

  ProcessDoubleHandle(LongSupplier pid, BooleanSupplier alive) {
    this.pid = pid;
    this.alive = alive;
  }

  @Override
  public long pid() {
    return pid.getAsLong();
  }

  @Override
  public boolean isAlive() {
    return alive.getAsBoolean();
  }

  @Override
  public Optional<ProcessHandle> parent() {
    throw unanswered();
  }

  @Override
  public Stream<ProcessHandle> children() {
    throw unanswered();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    throw unanswered();
  }

  @Override
  public Info info() {
    throw unanswered();
  }

  @Override
  public CompletableFuture<ProcessHandle> onExit() {
    throw unanswered();
  }

  @Override
  public boolean supportsNormalTermination() {
    throw unanswered();
  }

  @Override
  public boolean destroy() {
    throw unanswered();
  }

  @Override
  public boolean destroyForcibly() {
    throw unanswered();
  }

  @Override
  public int compareTo(ProcessHandle other) {
    return Long.compare(pid(), other.pid());
  }

  private static UnsupportedOperationException unanswered() {
    return new UnsupportedOperationException("the handle of a process double answers only its pid and liveness");
  }
}
