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
  private final Function<Process, BackendExit> exits;
  private final CompletableFuture<Process> outcome = new CompletableFuture<>();
  private final CompletableFuture<Optional<BackendExit>> ended = new CompletableFuture<>();
  private boolean begun;

  SessionStart(Supplier<Process> start, Function<Process, BackendExit> exits) {
    this.start = start;
    this.exits = exits;
  }

  void run() {
    synchronized (this) {
      if (outcome.isDone()) {
        ended.complete(Optional.empty());
        return;
      }
      begun = true;
    }
    Optional<BackendExit> abandoned = Optional.empty();
    Throwable unread = null;
    try {
      Process process = start.get();
      if (!outcome.complete(process)) {
        try {
          abandoned = Optional.of(exits.apply(process));
        } catch (Throwable failure) {
          unread = failure;
          throw failure;
        }
        ProcessTree.destroyTreeForcibly(abandoned.orElseThrow());
      }
    } catch (Throwable failure) {
      outcome.completeExceptionally(failure);
    } finally {
      if (unread != null) {
        ended.completeExceptionally(unread);
      } else {
        ended.complete(abandoned);
      }
    }
  }

  Process outcomeWithin(Duration wait) throws InterruptedException, TimeoutException, ExecutionException {
    return outcome.get(wait.toNanos(), TimeUnit.NANOSECONDS);
  }

  CompletionStage<Optional<BackendExit>> ended() {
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
