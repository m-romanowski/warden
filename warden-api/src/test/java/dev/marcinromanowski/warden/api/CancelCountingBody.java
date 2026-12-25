package dev.marcinromanowski.warden.api;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicInteger;

final class CancelCountingBody implements Flow.Publisher<List<ByteBuffer>> {

  private final AtomicInteger cancels = new AtomicInteger();

  @Override
  public void subscribe(Flow.Subscriber<? super List<ByteBuffer>> subscriber) {
    subscriber.onSubscribe(new Flow.Subscription() {
      @Override
      public void request(long more) {
        return;
      }

      @Override
      public void cancel() {
        cancels.incrementAndGet();
      }
    });
  }

  int cancels() {
    return cancels.get();
  }
}
