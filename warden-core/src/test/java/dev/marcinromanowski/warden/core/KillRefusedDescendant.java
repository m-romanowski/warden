package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;

final class KillRefusedDescendant implements ProcessHandle {

  private final RuntimeException killFailure;

  KillRefusedDescendant(RuntimeException killFailure) {
    this.killFailure = killFailure;
  }

  @Override
  public long pid() {
    return Long.MAX_VALUE;
  }

  @Override
  public Optional<ProcessHandle> parent() {
    return Optional.empty();
  }

  @Override
  public Stream<ProcessHandle> children() {
    return Stream.empty();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return Stream.empty();
  }

  @Override
  public Info info() {
    return new FixedProcessInfo(Optional.empty());
  }

  @Override
  public CompletableFuture<ProcessHandle> onExit() {
    return new CompletableFuture<>();
  }

  @Override
  public boolean supportsNormalTermination() {
    return true;
  }

  @Override
  public boolean destroy() {
    return false;
  }

  @Override
  public boolean destroyForcibly() {
    throw killFailure;
  }

  @Override
  public boolean isAlive() {
    return true;
  }

  @Override
  public int compareTo(ProcessHandle other) {
    return Long.compare(pid(), other.pid());
  }
}
