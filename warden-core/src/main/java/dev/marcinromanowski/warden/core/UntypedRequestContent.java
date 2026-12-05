package dev.marcinromanowski.warden.core;

import java.util.Optional;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.io.Content;

final class UntypedRequestContent implements Request.Content {

  private final Request.Content body;
  private volatile Throwable readFailure;
  private volatile boolean sent;
  private Throwable failed;

  private UntypedRequestContent(Request.Content body) {
    this.body = Preconditions.nonNull(body, "body");
  }

  static void forward(Request proxyToServerRequest, ClientExchange exchange) {
    Request.Content body = proxyToServerRequest.getBody();
    if (body == null) {
      return;
    }
    UntypedRequestContent upload = new UntypedRequestContent(body);
    exchange.uploads(upload);
    proxyToServerRequest.body(upload);
    proxyToServerRequest.onRequestSuccess(sent -> upload.sent = true);
  }

  @Override
  public String getContentType() {
    return null;
  }

  @Override
  public long getLength() {
    return body.getLength();
  }

  Optional<Throwable> readFailure() {
    return Optional.ofNullable(readFailure);
  }

  boolean sent() {
    return sent;
  }

  @Override
  public synchronized Content.Chunk read() {
    if (failed != null) {
      return Content.Chunk.from(failed, true);
    }
    Content.Chunk chunk = body.read();
    if (Content.Chunk.isFailure(chunk)) {
      readFailure = chunk.getFailure();
    }
    return chunk;
  }

  @Override
  public void demand(Runnable demandCallback) {
    synchronized (this) {
      if (failed == null) {
        body.demand(demandCallback);
        return;
      }
    }
    demandCallback.run();
  }

  @Override
  public void fail(Throwable failure) {
    fail(failure, true);
  }

  @Override
  public synchronized void fail(Throwable failure, boolean last) {
    if (failed != null) {
      return;
    }
    failed = failure;
    body.fail(failure, last);
  }

  @Override
  public boolean rewind() {
    return body.rewind();
  }
}
