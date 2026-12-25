package dev.marcinromanowski.warden.api;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicBoolean;

final class BytesBody implements Flow.Publisher<List<ByteBuffer>> {

  private final byte[] bytes;

  BytesBody(byte[] bytes) {
    this.bytes = bytes.clone();
  }

  @Override
  public void subscribe(Flow.Subscriber<? super List<ByteBuffer>> subscriber) {
    AtomicBoolean ended = new AtomicBoolean();
    subscriber.onSubscribe(new Flow.Subscription() {
      @Override
      public void request(long more) {
        if (!ended.compareAndSet(false, true)) {
          return;
        }
        if (more <= 0) {
          subscriber.onError(new IllegalArgumentException("a body takes positive demand"));
          return;
        }
        if (bytes.length > 0) {
          subscriber.onNext(List.of(ByteBuffer.wrap(bytes.clone())));
        }
        subscriber.onComplete();
      }

      @Override
      public void cancel() {
        ended.set(true);
      }
    });
  }
}
