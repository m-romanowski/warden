package dev.marcinromanowski.warden.examples.broker;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.locks.LockSupport;

final class FakeUpstream implements AutoCloseable {

  private static final long PAUSE_NANOS = 500_000_000L;

  private final HttpServer server;
  private final ExecutorService exchanges = Executors.newVirtualThreadPerTaskExecutor();
  private final String expected;

  private FakeUpstream(HttpServer server, String credential) {
    this.server = server;
    this.expected = "Bearer " + credential;
  }

  static FakeUpstream start(String credential) throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    FakeUpstream upstream = new FakeUpstream(server, credential);
    server.setExecutor(upstream.exchanges);
    server.createContext("/v1/events", upstream::answer);
    server.start();
    return upstream;
  }

  private void answer(HttpExchange exchange) throws IOException {
    try (exchange) {
      String given = exchange.getRequestHeaders()
          .getFirst("Authorization");
      if (!expected.equals(given)) {
        exchange.sendResponseHeaders(401, -1);
        return;
      }
      LockSupport.parkNanos(PAUSE_NANOS);
      exchange.sendResponseHeaders(200, 0);
      OutputStream events = exchange.getResponseBody();
      for (int event = 1; event <= 3; event++) {
        String line = "data: event " + event + "\n\n";
        events.write(line.getBytes(StandardCharsets.UTF_8));
        events.flush();
        LockSupport.parkNanos(PAUSE_NANOS);
      }
    }
  }

  URI uri() {
    return URI.create("http://127.0.0.1:" + server.getAddress()
        .getPort());
  }

  @Override
  public void close() {
    server.stop(0);
    exchanges.shutdownNow();
  }
}
