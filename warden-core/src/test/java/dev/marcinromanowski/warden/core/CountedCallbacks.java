package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;

final class CountedCallbacks extends Handler.Wrapper {

  private final Map<String, AtomicInteger> completions = new ConcurrentHashMap<>();
  private final List<Throwable> thrown = new CopyOnWriteArrayList<>();

  CountedCallbacks(Handler handler) {
    super(handler);
  }

  @Override
  public boolean handle(Request request, Response response, Callback callback) throws Exception {
    AtomicInteger completed = completions.computeIfAbsent(request.getHttpURI()
        .getPathQuery(), path -> new AtomicInteger());
    return super.handle(request, response, new Callback() {
      @Override
      public void succeeded() {
        completed.incrementAndGet();
        try {
          callback.succeeded();
        } catch (RuntimeException failure) {
          thrown.add(failure);
          throw failure;
        }
      }

      @Override
      public void failed(Throwable failure) {
        completed.incrementAndGet();
        try {
          callback.failed(failure);
        } catch (RuntimeException rethrown) {
          thrown.add(rethrown);
          throw rethrown;
        }
      }
    });
  }

  Map<String, Integer> completions() {
    Map<String, Integer> counted = new ConcurrentHashMap<>();
    completions.forEach((path, count) -> counted.put(path, count.get()));
    return counted;
  }

  List<Throwable> thrown() {
    return List.copyOf(thrown);
  }
}
