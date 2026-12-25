package dev.marcinromanowski.warden.examples.broker;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;

final class Upload implements Flow.Subscriber<ByteBuffer> {

  private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
  private final CompletableFuture<byte[]> read = new CompletableFuture<>();

  static CompletableFuture<byte[]> of(Flow.Publisher<ByteBuffer> body) {
    Upload upload = new Upload();
    body.subscribe(upload);
    return upload.read;
  }

  @Override
  public void onSubscribe(Flow.Subscription subscription) {
    subscription.request(Long.MAX_VALUE);
  }

  @Override
  public void onNext(ByteBuffer buffer) {
    byte[] batch = new byte[buffer.remaining()];
    buffer.get(batch);
    bytes.writeBytes(batch);
  }

  @Override
  public void onError(Throwable failure) {
    read.completeExceptionally(failure);
  }

  @Override
  public void onComplete() {
    read.complete(bytes.toByteArray());
  }
}
