package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpHeaderValue;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.MetaData;
import org.eclipse.jetty.server.HttpStream;
import org.eclipse.jetty.util.Callback;

final class ClientStream extends HttpStream.Wrapper {

  private final ClientExchange exchange;
  private final BooleanSupplier persistent;
  private final Runnable answerEnded;

  ClientStream(HttpStream wrapped, ClientExchange exchange, BooleanSupplier persistent, Runnable answerEnded) {
    super(wrapped);
    this.exchange = exchange;
    this.persistent = persistent;
    this.answerEnded = answerEnded;
  }

  @Override
  public void send(MetaData.Request request, MetaData.Response response, boolean last, ByteBuffer content, Callback callback) {
    if (response != null && HttpStatus.isInformational(response.getStatus())
        && response.getStatus() != HttpStatus.SWITCHING_PROTOCOLS_101) {
      super.send(request, response, last, content, callback);
      return;
    }
    boolean ending = response != null && !HttpStatus.isInformational(response.getStatus()) && !tunnel(request)
        && !(persistent.getAsBoolean() && exchange.requestEnded(getWrapped()));
    MetaData.Response answer = ending ? closing(response) : response;
    exchange.sending(answer);
    super.send(request, answer, last, content, new Callback.Nested(callback) {
      @Override
      public void succeeded() {
        exchange.sent(last);
        super.succeeded();
      }

      @Override
      public void failed(Throwable failure) {
        exchange.notSent(last, failure);
        super.failed(failure);
      }
    });
  }

  private static boolean tunnel(MetaData.Request request) {
    return HttpMethod.CONNECT.is(request.getMethod());
  }

  private static MetaData.Response closing(MetaData.Response response) {
    HttpFields fields = HttpFields.build(response.getHttpFields())
        .put(HttpHeader.CONNECTION, HttpHeaderValue.CLOSE.asString());
    return new MetaData.Response(
        response.getStatus(), response.getReason(), response.getHttpVersion(), fields, response.getContentLength(),
        response.getTrailersSupplier()
    );
  }

  @Override
  public void succeeded() {
    exchange.ended();
    try {
      super.succeeded();
    } finally {
      answerEnded.run();
    }
  }

  @Override
  public void failed(Throwable failure) {
    exchange.ended();
    try {
      super.failed(failure);
    } finally {
      answerEnded.run();
    }
  }
}
