package dev.marcinromanowski.warden.api;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Flow;

final class BodyReader implements Flow.Subscriber<List<ByteBuffer>> {

  private final ByteArrayOutputStream read = new ByteArrayOutputStream();
  private Flow.Subscription subscription;
  private String ending = "open";

  @Override
  public void onSubscribe(Flow.Subscription given) {
    subscription = given;
  }

  @Override
  public void onNext(List<ByteBuffer> batch) {
    for (ByteBuffer buffer : batch) {
      byte[] bytes = new byte[buffer.remaining()];
      buffer.get(bytes);
      read.writeBytes(bytes);
    }
  }

  @Override
  public void onError(Throwable failure) {
    ending = "failed";
  }

  @Override
  public void onComplete() {
    ending = "complete";
  }

  void request(long more) {
    subscription.request(more);
  }

  void cancel() {
    subscription.cancel();
  }

  String seen() {
    return read.toString(StandardCharsets.UTF_8) + "|" + ending;
  }
}
