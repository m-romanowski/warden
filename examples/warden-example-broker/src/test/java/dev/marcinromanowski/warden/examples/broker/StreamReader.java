package dev.marcinromanowski.warden.examples.broker;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;

final class StreamReader implements Flow.Subscriber<List<ByteBuffer>> {

  private final StringBuffer read = new StringBuffer();
  private final CompletableFuture<String> ending = new CompletableFuture<>();
  private Flow.Subscription subscription;

  @Override
  public void onSubscribe(Flow.Subscription given) {
    subscription = given;
    given.request(1);
  }

  @Override
  public void onNext(List<ByteBuffer> batch) {
    batch.forEach(buffer -> read.append(StandardCharsets.UTF_8.decode(buffer)));
    subscription.request(1);
  }

  @Override
  public void onError(Throwable failure) {
    ending.complete("failed");
  }

  @Override
  public void onComplete() {
    ending.complete("complete");
  }

  void cancel() {
    subscription.cancel();
  }

  String read() {
    return read.toString();
  }

  CompletableFuture<String> ending() {
    return ending;
  }
}
