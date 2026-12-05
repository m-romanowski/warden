package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.OptionalLong;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.util.Callback;

final class ClientWrites {

  private final Utf8HostRequestStream heads;
  private final Runnable answerEnded;
  private Request exchangeRequest;
  private ClientExchange exchange;
  private long exchanges;
  private ClientExchange writing;
  private boolean headNext;
  private OptionalLong endedHereAt = OptionalLong.empty();

  ClientWrites(Utf8HostRequestStream heads, Runnable answerEnded) {
    this.heads = Preconditions.nonNull(heads, "heads");
    this.answerEnded = Preconditions.nonNull(answerEnded, "answerEnded");
  }

  ClientExchange sight(Request request, ExchangeLines lines) {
    Request base = Request.unWrap(request);
    ClientExchange sighted;
    synchronized (this) {
      if (base == exchangeRequest) {
        return exchange;
      }
      exchanges++;
      exchangeRequest = base;
      Optional<SentTarget> sent = heads.sighted(exchanges);
      exchange = new ClientExchange(exchanges, this, lines, ExchangeSubject.of(request, sent), sent);
      sighted = exchange;
    }
    lines.opened(sighted);
    request.addHttpStreamWrapper(stream -> new ClientStream(stream, sighted, request.getConnectionMetaData()::isPersistent,
        answerEnded));
    return sighted;
  }

  Optional<RawRequestHead> head(long number) {
    return heads.head(number);
  }

  synchronized void headSending(ClientExchange sending) {
    writing = sending;
    headNext = true;
  }

  synchronized void endedHere() {
    if (endedHereAt.isEmpty()) {
      endedHereAt = OptionalLong.of(EventOrder.next());
    }
  }

  synchronized OptionalLong endedHereAt() {
    return endedHereAt;
  }

  synchronized void ended(ClientExchange exchange) {
    if (writing == exchange) {
      writing = null;
    }
  }

  Callback tracked(Callback callback, ByteBuffer... buffers) {
    ClientExchange answering;
    boolean carriesHead;
    synchronized (this) {
      answering = writing;
      carriesHead = headNext && buffers.length > 0;
      headNext = false;
    }
    if (answering == null) {
      return callback;
    }
    long before = remaining(buffers);
    long headLength = carriesHead ? buffers[0].remaining() : 0;
    return new Callback.Nested(callback) {
      @Override
      public void succeeded() {
        answering.accepted(before - remaining(buffers), carriesHead, headLength);
        super.succeeded();
      }

      @Override
      public void failed(Throwable failure) {
        answering.accepted(before - remaining(buffers), carriesHead, headLength);
        super.failed(failure);
      }
    };
  }

  private static long remaining(ByteBuffer... buffers) {
    long remaining = 0;
    for (ByteBuffer buffer : buffers) {
      remaining += buffer == null ? 0 : buffer.remaining();
    }
    return remaining;
  }
}
