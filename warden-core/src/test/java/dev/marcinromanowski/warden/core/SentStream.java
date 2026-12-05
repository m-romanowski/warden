package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.MetaData;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.server.HttpStream;
import org.eclipse.jetty.util.Callback;

final class SentStream implements HttpStream {

  private final Throwable unconsumed;
  private final List<MetaData.Response> heads = new CopyOnWriteArrayList<>();
  private final AtomicInteger consumed = new AtomicInteger();

  SentStream() {
    this(null);
  }

  SentStream(Throwable unconsumed) {
    this.unconsumed = unconsumed;
  }

  List<MetaData.Response> heads() {
    return heads;
  }

  int consumed() {
    return consumed.get();
  }

  @Override
  public String getId() {
    return "sent";
  }

  @Override
  public Content.Chunk read() {
    return null;
  }

  @Override
  public void demand() {
  }

  @Override
  public void prepareResponse(HttpFields.Mutable headers) {
  }

  @Override
  public void send(MetaData.Request request, MetaData.Response response, boolean last, ByteBuffer content, Callback callback) {
    if (response != null) {
      heads.add(response);
    }
    callback.succeeded();
  }

  @Override
  public Runnable cancelSend(Throwable cause, Callback callback) {
    return () -> callback.failed(cause);
  }

  @Override
  public long getIdleTimeout() {
    return 0;
  }

  @Override
  public void setIdleTimeout(long idleTimeoutMillis) {
  }

  @Override
  public boolean isCommitted() {
    return false;
  }

  @Override
  public Throwable consumeAvailable() {
    consumed.incrementAndGet();
    return unconsumed;
  }
}
