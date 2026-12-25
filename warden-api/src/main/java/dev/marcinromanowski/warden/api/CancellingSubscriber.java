package dev.marcinromanowski.warden.api;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;

final class CancellingSubscriber implements Flow.Subscriber<List<ByteBuffer>> {

  @Override
  public void onSubscribe(Flow.Subscription subscription) {
    subscription.cancel();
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
}
