package dev.marcinromanowski.warden.api;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

final class WrittenReader implements Flow.Subscriber<List<ByteBuffer>> {

  private final List<String> batches = new CopyOnWriteArrayList<>();
  private final CompletableFuture<String> ending = new CompletableFuture<>();
  private Flow.Subscription subscription;

  @Override
  public void onSubscribe(Flow.Subscription given) {
    subscription = given;
  }

  @Override
  public void onNext(List<ByteBuffer> batch) {
    batch.forEach(buffer -> batches.add(StandardCharsets.UTF_8.decode(buffer)
        .toString()));
  }

  @Override
  public void onError(Throwable failure) {
    ending.complete("failed");
  }

  @Override
  public void onComplete() {
    ending.complete("complete");
  }

  void request(long more) {
    subscription.request(more);
  }

  void cancel() {
    subscription.cancel();
  }

  List<String> batches() {
    return List.copyOf(batches);
  }

  String ending() throws Exception {
    return ending.get(10, TimeUnit.SECONDS);
  }

  boolean endedYet() {
    return ending.isDone();
  }
}
