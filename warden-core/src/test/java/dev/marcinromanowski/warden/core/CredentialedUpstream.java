package dev.marcinromanowski.warden.core;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

final class CredentialedUpstream implements AutoCloseable {

  static final String ANSWER = "answer of the real upstream";

  private final HttpServer server;
  private final List<String> credentials = new CopyOnWriteArrayList<>();
  private final List<String> bodies = new CopyOnWriteArrayList<>();

  private CredentialedUpstream(HttpServer server) {
    this.server = server;
  }

  static CredentialedUpstream start() throws IOException {
    CredentialedUpstream upstream = new CredentialedUpstream(
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
    );
    upstream.server.createContext("/", upstream::answer);
    upstream.server.start();
    return upstream;
  }

  private void answer(HttpExchange exchange) throws IOException {
    try (exchange) {
      String credential = String.valueOf(exchange.getRequestHeaders()
          .getFirst("Authorization"));
      credentials.add(credential);
      bodies.add(new String(exchange.getRequestBody()
          .readAllBytes(), StandardCharsets.UTF_8));
      exchange.getResponseHeaders()
          .add("Set-Cookie", "session=" + credential);
      exchange.getResponseHeaders()
          .add("Authentication-Info", credential);
      exchange.getResponseHeaders()
          .add("X-Control", "kept");
      byte[] body = ANSWER.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody()
          .write(body);
    }
  }

  int port() {
    return server.getAddress()
        .getPort();
  }

  List<String> credentials() {
    return List.copyOf(credentials);
  }

  List<String> bodies() {
    return List.copyOf(bodies);
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
