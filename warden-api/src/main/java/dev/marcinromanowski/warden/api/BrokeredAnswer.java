package dev.marcinromanowski.warden.api;

import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicReference;

final class BrokeredAnswer extends CompletableFuture<BrokeredResponse> {

  private final AtomicReference<CompletableFuture<?>> followed = new AtomicReference<>();

  void follow(CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent) {
    followed.set(sent);
    sent.whenComplete((response, failure) -> {
      if (failure != null) {
        completeExceptionally(failure);
        return;
      }
      take(response);
    });
    if (isDone()) {
      sent.cancel(true);
    }
  }

  private void take(HttpResponse<Flow.Publisher<List<ByteBuffer>>> response) {
    boolean taken = false;
    try {
      taken = complete(BrokeredResponse.of(response.statusCode(), response.headers(), response.body()));
    } catch (RuntimeException unusable) {
      completeExceptionally(unusable);
    }
    if (!taken && response.body() != null) {
      response.body()
          .subscribe(new CancellingSubscriber());
    }
  }

  @Override
  public boolean cancel(boolean mayInterruptIfRunning) {
    boolean cancelled = super.cancel(mayInterruptIfRunning);
    CompletableFuture<?> sent = followed.get();
    if (sent != null) {
      sent.cancel(mayInterruptIfRunning);
    }
    return cancelled;
  }
}
