package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SilentClientAfterAnswerTest {

  private static final long TIME_BOUND_MILLIS = 2_000;
  private static final long MARGIN_MILLIS = 2_000;
  private static final List<NetworkRule> RULES = List.of(
      new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"), NetworkRule.allowHost("*", "every other host")
  );

  private final Server server = new Server();

  private SandboxProxyServer started() {
    return SandboxProxyServer.startOnLoopback(
        InetAddress.getLoopbackAddress(), RULES, Optional.empty(), "silent", SilentClientAfterAnswerTest::ignored,
        (host, port, context, promise) -> promise.failed(new UnknownHostException("no lookup")), server
    );
  }

  private static void ignored(String line) {
    assertThat(line)
        .isNotNull();
  }

  private ServerConnector listener() {
    return (ServerConnector) server.getConnectors()[0];
  }

  private static Socket answered(SandboxProxyServer proxy, String request) throws Exception {
    Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port());
    String wire = request.replace("\\r\\n", "\r\n");
    client.getOutputStream()
        .write(wire.getBytes(StandardCharsets.US_ASCII));
    client.getInputStream()
        .readAllBytes();
    return client;
  }

  private long millisUntilClosed(long limitMillis) throws InterruptedException {
    long started = System.nanoTime();
    ServerConnector listener = listener();
    while (!listener.getConnectedEndPoints()
        .isEmpty() && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < limitMillis) {
      TimeUnit.MILLISECONDS.sleep(10);
    }
    return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "GET http://denied.example/x HTTP/1.1\\r\\nHost: denied.example\\r\\nConnection: close\\r\\n\\r\\n",
      "GET http://allowed.example/x HTTP/1.0\\r\\n\\r\\n",
      "POST http://allowed.example/x HTTP/1.1\\r\\nHost: allowed.example\\r\\nConnection: close\\r\\nContent-Length: 5\\r\\n\\r\\nhello",
      "POST http://denied.example/x HTTP/1.1\\r\\nHost: denied.example\\r\\nContent-Length: 100000\\r\\n\\r\\nhello",
      "CONNECT denied.example:443 HTTP/1.1\\r\\nHost: denied.example:443\\r\\n\\r\\n",
      "GET http://allowed.example/x HTTP/9.9\\r\\n\\r\\n",
      "GET http://allowed.example:99999/x HTTP/1.1\\r\\nHost: allowed.example:99999\\r\\nConnection: close\\r\\n\\r\\n"
  })
  void endsaClientThatStaysSilentAfterItsAnswerAtTheTimeBound(String request) throws Exception {
    long closedAfter;
    try (SandboxProxyServer proxy = started(); Socket client = answered(proxy, request)) {
      closedAfter = millisUntilClosed(TIME_BOUND_MILLIS + MARGIN_MILLIS);
      assertThat(client.isClosed())
          .isFalse();
    }

    assertThat(closedAfter)
        .isBetween(TIME_BOUND_MILLIS - 200, TIME_BOUND_MILLIS + MARGIN_MILLIS - 1);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "GET http://allowed.example:99999/x HTTP/1.0\\r\\n\\r\\n",
      "GET http://127.0.0.1:9/x HTTP/1.1\\r\\nHost: 127.0.0.1:9\\r\\nConnection: close\\r\\n\\r\\n",
      "GET http://a.example/x HTTP/1.1\\r\\nHost: b.example\\r\\nConnection: close\\r\\n\\r\\n",
      "GET ftp://allowed.example/x HTTP/1.1\\r\\nHost: allowed.example\\r\\nConnection: close\\r\\n\\r\\n",
      "GET http://a!b.example/x HTTP/1.0\\r\\n\\r\\n",
      "CONNECT allowed.example HTTP/1.1\\r\\nHost: allowed.example\\r\\n\\r\\n",
      "CONNECT allowed.example:+81 HTTP/1.1\\r\\nHost: allowed.example:+81\\r\\n\\r\\n",
      "CONNECT 127.0.0.1:9 HTTP/1.1\\r\\nHost: 127.0.0.1:9\\r\\n\\r\\n",
      "POST http://denied.example/ HTTP/1.1\\r\\nHost: denied.example\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0000000000000000\\r\\n\\r\\n"
          + "GET http://allowed.example/ HTTP/1.1\\r\\nHost: allowed.example\\r\\n\\r\\n",
      "POST http://denied.example/ HTTP/1.1\\r\\nHost: denied.example\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0000000000000000\\r\\n\\r\\n"
          + "CONNECT allowed.example:443 HTTP/1.1\\r\\nHost: allowed.example:443\\r\\n\\r\\n"
  })
  void leavesHalfClosedaSilentClientRefusedOnTheThreadThatReadItsHeadUntilItEnds(String request) throws Exception {
    long afterTheClientEnded;
    try (SandboxProxyServer proxy = started()) {
      Socket client = answered(proxy, request);
      TimeUnit.MILLISECONDS.sleep(TIME_BOUND_MILLIS + 500);
      assertThat(listener().getConnectedEndPoints())
          .hasSize(1);
      client.close();
      afterTheClientEnded = millisUntilClosed(TIME_BOUND_MILLIS);
    }

    assertThat(afterTheClientEnded)
        .isLessThan(TIME_BOUND_MILLIS / 2);
  }

  @Test
  void endsaHalfClosedClientAtTheIdleTimeoutAndHoldsThreeHundredSeconds() throws Exception {
    long closedAfter;
    long idleTimeout;
    try (SandboxProxyServer proxy = started()) {
      ServerConnector listener = listener();
      idleTimeout = listener.getIdleTimeout();
      listener.setIdleTimeout(200);
      try (Socket client = answered(proxy, "GET http://allowed.example:99999/x HTTP/1.0\\r\\n\\r\\n")) {
        closedAfter = millisUntilClosed(TIME_BOUND_MILLIS + MARGIN_MILLIS);
        assertThat(client.isClosed())
            .isFalse();
      }
    }

    assertThat(idleTimeout)
        .isEqualTo(300_000);
    assertThat(closedAfter)
        .isLessThan(TIME_BOUND_MILLIS + MARGIN_MILLIS);
  }
}
