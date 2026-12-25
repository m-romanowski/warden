package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredRequest;
import dev.marcinromanowski.warden.api.BrokeredRequestHandler;
import dev.marcinromanowski.warden.api.BrokeredResponse;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

final class ScriptedHook implements BrokeredRequestHandler {

  private final Function<BrokeredRequest, CompletableFuture<BrokeredResponse>> answer;
  private final List<BrokeredRequest> requests = new CopyOnWriteArrayList<>();
  private final List<Thread> threads = new CopyOnWriteArrayList<>();

  ScriptedHook(Function<BrokeredRequest, CompletableFuture<BrokeredResponse>> answer) {
    this.answer = answer;
  }

  static ScriptedHook answering(int status, String body) {
    return new ScriptedHook(request -> CompletableFuture.completedFuture(response(status, Map.of(), body)));
  }

  static BrokeredResponse response(int status, Map<String, List<String>> fields, String body) {
    return new BrokeredResponse(status, HttpHeaders.of(fields, (name, value) -> true),
        BatchPublisher.of(body.getBytes(StandardCharsets.UTF_8)));
  }

  @Override
  public CompletableFuture<BrokeredResponse> handle(BrokeredRequest request) {
    requests.add(request);
    threads.add(Thread.currentThread());
    return answer.apply(request);
  }

  List<BrokeredRequest> requests() {
    return List.copyOf(requests);
  }

  List<Thread> threads() {
    return List.copyOf(threads);
  }

  int calls() {
    return requests.size();
  }
}
