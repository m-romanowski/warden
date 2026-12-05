package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.Supplier;

final class SessionStart {

  private final Supplier<Process> start;
  private final CompletableFuture<Process> outcome = new CompletableFuture<>();
  private final CompletableFuture<Optional<Process>> ended = new CompletableFuture<>();
  private boolean begun;

  SessionStart(Supplier<Process> start) {
    this.start = start;
  }

  void run() {
    synchronized (this) {
      if (outcome.isDone()) {
        ended.complete(Optional.empty());
        return;
      }
      begun = true;
    }
    Optional<Process> abandoned = Optional.empty();
    try {
      Process process = start.get();
      if (!outcome.complete(process)) {
        abandoned = Optional.of(process);
        ProcessTree.destroyTreeForcibly(process);
      }
    } catch (Throwable failure) {
      outcome.completeExceptionally(failure);
    } finally {
      ended.complete(abandoned);
    }
  }

  Process outcomeWithin(Duration wait) throws InterruptedException, TimeoutException, ExecutionException {
    return outcome.get(wait.toNanos(), TimeUnit.NANOSECONDS);
  }

  CompletionStage<Optional<Process>> ended() {
    return ended;
  }

  synchronized boolean abandon(Function<Boolean, RuntimeException> refusalByWhetherItBegan) {
    boolean abandoned = outcome.completeExceptionally(refusalByWhetherItBegan.apply(begun));
    if (!begun) {
      ended.complete(Optional.empty());
    }
    return abandoned;
  }
}
