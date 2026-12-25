package dev.marcinromanowski.warden.examples.broker;

import dev.marcinromanowski.warden.api.BrokeredRequest;
import dev.marcinromanowski.warden.api.BrokeredRequestHandler;
import dev.marcinromanowski.warden.api.BrokeredResponse;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;

final class BrokeringHook implements BrokeredRequestHandler {

  private static final List<String> FORWARDED = List.of("Accept", "Content-Type");
  private static final int OK = 200;

  private final byte[] expected;
  private final URI service;
  private final HttpClient client;
  private final SharedCredential credential;
  private final Duration silence;

  BrokeringHook(String placeholder, URI service, HttpClient client, SharedCredential credential, Duration silence) {
    this.expected = bytes("Bearer " + placeholder);
    this.service = service;
    this.client = client;
    this.credential = credential;
    this.silence = silence;
  }

  @Override
  public CompletableFuture<BrokeredResponse> handle(BrokeredRequest request) {
    String given = request.headers()
        .firstValue("Authorization")
        .orElse("");
    if (!MessageDigest.isEqual(expected, bytes(given))) {
      return CompletableFuture.completedFuture(BrokeredResponse.of(403, contentType("text/plain"), bytes("wrong key\n")));
    }
    return Upload.of(request.body())
        .thenApply(upload -> BrokeredResponse.writing(OK, contentType("text/event-stream"), body -> relay(request, upload, body))
            .withLineInSilence(silence, ": waiting\n"));
  }

  private void relay(BrokeredRequest request, byte[] upload, OutputStream body) throws Exception {
    String token;
    try {
      token = credential.current()
          .get();
    } catch (ExecutionException unrenewed) {
      body.write(error("the credential could not be renewed"));
      return;
    }
    HttpResponse<InputStream> answer;
    try {
      answer = client.send(sent(request, upload, token), HttpResponse.BodyHandlers.ofInputStream());
    } catch (IOException unreachable) {
      body.write(error("the service could not be reached"));
      return;
    }
    try (InputStream events = answer.body()) {
      if (answer.statusCode() != OK) {
        body.write(error("the service refused the request with " + answer.statusCode()));
        return;
      }
      events.transferTo(body);
    }
  }

  private HttpRequest sent(BrokeredRequest request, byte[] upload, String token) {
    HttpRequest.Builder sent = HttpRequest.newBuilder(URI.create(service + request.path()))
        .method(request.method(), HttpRequest.BodyPublishers.ofByteArray(upload));
    for (String name : FORWARDED) {
      request.headers()
          .allValues(name)
          .forEach(value -> sent.header(name, value));
    }
    return sent.setHeader("Authorization", "Bearer " + token)
        .build();
  }

  private static byte[] error(String words) {
    return bytes("event: error\ndata: " + words + "\n\n");
  }

  private static HttpHeaders contentType(String type) {
    return HttpHeaders.of(Map.of("Content-Type", List.of(type)), (name, value) -> true);
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }
}
