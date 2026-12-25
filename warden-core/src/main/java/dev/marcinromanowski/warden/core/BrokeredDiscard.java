package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;
import java.util.function.Consumer;

final class BrokeredDiscard implements Flow.Subscriber<List<ByteBuffer>> {

  private final Consumer<Flow.Subscription> cancelling;

  BrokeredDiscard(Consumer<Flow.Subscription> cancelling) {
    this.cancelling = cancelling;
  }

  @Override
  public void onSubscribe(Flow.Subscription subscription) {
    if (subscription != null) {
      cancelling.accept(subscription);
    }
  }

  @Override
  public void onNext(List<ByteBuffer> batch) {
    return;
  }

  @Override
  public void onError(Throwable failure) {
    return;
  }

  @Override
  public void onComplete() {
    return;
  }

  static Flow.Subscription unrequested() {
    return new Flow.Subscription() {
      @Override
      public void request(long more) {
        return;
      }

      @Override
      public void cancel() {
        return;
      }
    };
  }
}
