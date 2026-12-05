package dev.marcinromanowski.warden.core;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.client.ProtocolHandler;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.client.Response;
import org.eclipse.jetty.client.Result;
import org.eclipse.jetty.client.transport.HttpRequest;
import org.eclipse.jetty.client.transport.ResponseListeners;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.io.Content;

final class SuccessHoldingProtocolHandler implements ProtocolHandler, AutoCloseable {

  private static final long HOLD_SECONDS = 30;

  private final int status;
  private final CountDownLatch held = new CountDownLatch(1);
  private final CountDownLatch released = new CountDownLatch(1);
  private volatile boolean committedWhileHeld;

  SuccessHoldingProtocolHandler(int status) {
    this.status = status;
  }

  @Override
  public String getName() {
    return "holds an answer at its success";
  }

  @Override
  public boolean accept(Request request, Response response) {
    return response.getStatus() == status;
  }

  @Override
  public Response.Listener getResponseListener() {
    return new Response.Listener() {
      private ResponseListeners listeners;

      @Override
      public void onBegin(Response response) {
        HttpRequest request = (HttpRequest) response.getRequest();
        listeners = request.getResponseListeners();
        listeners.notifyBegin(response);
      }

      @Override
      public boolean onHeader(Response response, HttpField field) {
        return listeners.notifyHeader(response, field);
      }

      @Override
      public void onHeaders(Response response) {
        listeners.notifyHeaders(response);
      }

      @Override
      public void onContentSource(Response response, Content.Source contentSource) {
        listeners.notifyContentSource(response, contentSource);
      }

      @Override
      public void onSuccess(Response response) {
        held.countDown();
        try {
          released.await(HOLD_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException interrupted) {
          Thread.currentThread()
              .interrupt();
        }
        committedWhileHeld = released.getCount() > 0;
        listeners.notifySuccess(response);
      }

      @Override
      public void onFailure(Response response, Throwable failure) {
        listeners.notifyFailure(response, failure);
      }

      @Override
      public void onComplete(Result result) {
        listeners.notifyComplete(result);
      }
    };
  }

  boolean awaitHeld(long seconds) throws InterruptedException {
    return held.await(seconds, TimeUnit.SECONDS);
  }

  boolean held() {
    return held.getCount() == 0;
  }

  boolean committedBeforeRelease() {
    return committedWhileHeld;
  }

  @Override
  public void close() {
    released.countDown();
  }
}
