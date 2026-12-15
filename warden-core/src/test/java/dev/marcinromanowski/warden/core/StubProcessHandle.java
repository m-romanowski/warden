package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

final class StubProcessHandle implements ProcessHandle {

  final List<ProcessHandle> descendants = new CopyOnWriteArrayList<>();
  private final CompletableFuture<ProcessHandle> exited = new CompletableFuture<>();
  volatile boolean alive;
  volatile Optional<ProcessHandle> parent = Optional.empty();
  Runnable onDescendants = () -> {};
  Runnable onIsAlive = () -> {};
  java.util.function.BooleanSupplier aliveAs;
  int pollsBeforeExit = Integer.MAX_VALUE;
  boolean forbidOnExit;
  int descendantReads;
  int graceful;
  int forced;
  long exitsAt = Long.MAX_VALUE;
  long pid = 42;

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public Optional<ProcessHandle> parent() {
    return parent;
  }

  @Override
  public Stream<ProcessHandle> children() {
    return Stream.empty();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    descendantReads++;
    onDescendants.run();
    return descendants.stream();
  }

  @Override
  public Info info() {
    throw new UnsupportedOperationException();
  }

  @Override
  public CompletableFuture<ProcessHandle> onExit() {
    if (forbidOnExit) {
      throw new IllegalStateException("close must poll isAlive without an onExit reaper delay");
    }
    boolean running = aliveAs != null ? aliveAs.getAsBoolean() : alive;
    return running ? exited : CompletableFuture.completedFuture(this);
  }

  @Override
  public boolean supportsNormalTermination() {
    return true;
  }

  @Override
  public boolean destroy() {
    graceful++;
    return true;
  }

  @Override
  public boolean destroyForcibly() {
    forced++;
    alive = false;
    exited.complete(this);
    return true;
  }

  @Override
  public boolean isAlive() {
    onIsAlive.run();
    if (aliveAs != null) {
      return aliveAs.getAsBoolean();
    }
    if (System.nanoTime() >= exitsAt) {
      alive = false;
    }
    if (alive && graceful > 0 && --pollsBeforeExit <= 0) {
      alive = false;
      exited.complete(this);
    }
    return alive;
  }

  @Override
  public int compareTo(ProcessHandle other) {
    return Long.compare(pid(), other.pid());
  }

}
