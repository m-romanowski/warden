package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.stream.Stream;

final class ListDroppedExit implements BackendExit {

  private final BackendExit real;
  private final Consumer<BackendExit> afterTheKill;
  private final Runnable afterTheClose;
  private final AtomicBoolean killed = new AtomicBoolean();

  ListDroppedExit(BackendExit real, Consumer<BackendExit> afterTheKill, Runnable afterTheClose) {
    this.real = real;
    this.afterTheKill = afterTheKill;
    this.afterTheClose = afterTheClose;
  }

  @Override
  public long pid() {
    return real.pid();
  }

  @Override
  public boolean ended() {
    return real.ended();
  }

  @Override
  public void signal(BackendSignal signal) {
    real.signal(signal);
    if (signal == BackendSignal.KILL && killed.compareAndSet(false, true)) {
      afterTheKill.accept(real);
    }
  }

  @Override
  public OptionalInt exitStatus() {
    return real.exitStatus();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return Stream.empty();
  }

  @Override
  public boolean awaitEnded(Duration bound) throws InterruptedException {
    return real.awaitEnded(bound);
  }

  @Override
  public void close() {
    try {
      real.close();
    } finally {
      afterTheClose.run();
    }
  }
}
