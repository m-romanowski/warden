package dev.marcinromanowski.warden.api;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Flow;
import javax.net.ssl.SSLSession;

record AnsweredHttpResponse(int statusCode, HttpHeaders headers, Flow.Publisher<List<ByteBuffer>> body)
    implements HttpResponse<Flow.Publisher<List<ByteBuffer>>> {

  @Override
  public HttpRequest request() {
    return HttpRequest.newBuilder(uri())
        .build();
  }

  @Override
  public Optional<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> previousResponse() {
    return Optional.empty();
  }

  @Override
  public Optional<SSLSession> sslSession() {
    return Optional.empty();
  }

  @Override
  public URI uri() {
    return URI.create("http://upstream.example/");
  }

  @Override
  public HttpClient.Version version() {
    return HttpClient.Version.HTTP_1_1;
  }
}
