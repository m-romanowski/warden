package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.MetaData;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.server.HttpStream;
import org.eclipse.jetty.server.TunnelSupport;
import org.eclipse.jetty.util.Callback;

final class ConsumeOrderStream implements HttpStream {

  static final String CONSUMED_BEFORE_THE_HEAD = "consume returned before the head's write";
  static final String CONSUMED_INSIDE_THE_HEAD = "consume returned inside the head's write";
  static final String HEAD = "head";

  private final HttpStream wrapped;
  private final List<String> events = new CopyOnWriteArrayList<>();

  ConsumeOrderStream(HttpStream wrapped) {
    this.wrapped = wrapped;
  }

  List<String> events() {
    return events;
  }

  @Override
  public Throwable consumeAvailable() {
    boolean insideTheHead = StackWalker.getInstance()
        .walk(frames -> frames.anyMatch(frame -> frame.getClassName()
            .equals(ClientStream.class.getName()) && frame.getMethodName()
            .equals("send")));
    Throwable unconsumed = wrapped.consumeAvailable();
    events.add(insideTheHead ? CONSUMED_INSIDE_THE_HEAD : CONSUMED_BEFORE_THE_HEAD);
    return unconsumed;
  }

  @Override
  public void send(MetaData.Request request, MetaData.Response response, boolean last, ByteBuffer content, Callback callback) {
    if (response != null) {
      events.add(HEAD);
    }
    wrapped.send(request, response, last, content, callback);
  }

  @Override
  public String getId() {
    return wrapped.getId();
  }

  @Override
  public Content.Chunk read() {
    return wrapped.read();
  }

  @Override
  public void demand() {
    wrapped.demand();
  }

  @Override
  public void prepareResponse(HttpFields.Mutable headers) {
    wrapped.prepareResponse(headers);
  }

  @Override
  public Runnable cancelSend(Throwable cause, Callback callback) {
    return wrapped.cancelSend(cause, callback);
  }

  @Override
  public void push(MetaData.Request resource) {
    wrapped.push(resource);
  }

  @Override
  public long getIdleTimeout() {
    return wrapped.getIdleTimeout();
  }

  @Override
  public void setIdleTimeout(long idleTimeoutMillis) {
    wrapped.setIdleTimeout(idleTimeoutMillis);
  }

  @Override
  public boolean isCommitted() {
    return wrapped.isCommitted();
  }

  @Override
  public TunnelSupport getTunnelSupport() {
    return wrapped.getTunnelSupport();
  }

  @Override
  public void succeeded() {
    wrapped.succeeded();
  }

  @Override
  public void failed(Throwable failure) {
    wrapped.failed(failure);
  }

  @Override
  public InvocationType getInvocationType() {
    return wrapped.getInvocationType();
  }
}
