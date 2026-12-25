package dev.marcinromanowski.warden.api;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;

final class WrittenBody implements Flow.Publisher<List<ByteBuffer>> {

  private final BrokeredWriter writer;

  WrittenBody(BrokeredWriter writer) {
    this.writer = writer;
  }

  @Override
  public void subscribe(Flow.Subscriber<? super List<ByteBuffer>> subscriber) {
    subscriber.onSubscribe(new BodyWriting(writer, subscriber));
  }
}
