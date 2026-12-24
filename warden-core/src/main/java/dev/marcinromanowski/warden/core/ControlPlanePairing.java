package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class ControlPlanePairing {

  private final CompletableFuture<ControlPlaneBridged> bridged = new CompletableFuture<>();
  private final long deadline;
  private volatile int discarded;

  ControlPlanePairing(Duration wait) {
    this.deadline = System.nanoTime() + wait.toNanos();
  }

  ControlPlaneBridged await() throws InterruptedException, ExecutionException, TimeoutException {
    return bridged.get(nanosLeft(), TimeUnit.NANOSECONDS);
  }

  ControlPlaneBridged settled() throws InterruptedException, ExecutionException {
    return bridged.get();
  }

  boolean waits() {
    return !bridged.isDone() && nanosLeft() > 0;
  }

  long nanosLeft() {
    return deadline - System.nanoTime();
  }

  boolean pair(ControlPlaneBridged connection) {
    return bridged.complete(connection);
  }

  boolean withdraw() {
    return bridged.cancel(false);
  }

  void fail(Throwable failure) {
    bridged.completeExceptionally(failure);
  }

  void discardedOne() {
    discarded = discarded + 1;
  }

  int discarded() {
    return discarded;
  }
}
