package dev.marcinromanowski.warden.api;

import java.util.concurrent.CompletableFuture;

final class BrokeredAnswer extends CompletableFuture<BrokeredResponse> {

  private final CompletableFuture<?> sent;

  BrokeredAnswer(CompletableFuture<?> sent) {
    this.sent = sent;
  }

  @Override
  public boolean cancel(boolean mayInterruptIfRunning) {
    boolean cancelled = super.cancel(mayInterruptIfRunning);
    sent.cancel(mayInterruptIfRunning);
    return cancelled;
  }
}
