package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.UnknownHostException;
import java.nio.channels.ServerSocketChannel;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(30)
class SandboxProxyServerTest {

  private static final int EXCHANGE_TIMEOUT_MILLIS = 10_000;
  private static final int HELD_CONNECT_MILLIS = 2_000;
  private static final Pattern CODE_POINT = Pattern.compile("\\{([0-9a-f]+)}");
  private static final long LATE_CONNECTION_GRACE_MILLIS = 1000;
  private static final long LOOKUP_FINISH_MILLIS = 300;
  private static final int BACKLOG_FILLERS = 8;
  private static final int FILLER_CONNECT_MILLIS = 300;
  private static final int OVERSIZED = 9_000;
  private static final int LONG_METHOD = 3000;
  private static final long UPLOAD_BYTES = 8L * 1024 * 1024;
  private static final int PART_OF_AN_UPLOAD_BYTES = 64 * 1024;
  private static final int UPLOAD_PART_BYTES = 16 * 1024;
  private static final long SLOW_PART_MILLIS = 100;
  private static final long DRAIN_MARGIN_MILLIS = 2_000;
  private static final int DRAIN_READ_BYTES = 16_384;
  private static final Pattern CONTENT_LENGTH = Pattern.compile("(?i)Content-Length: ([0-9]+)");
  private static final long POLL_MILLIS = 10L;
  private static final long USER_INFO_SETTLE_MILLIS = 300;
  private static final long ANSWERED_AT_ONCE_MILLIS = 1_000;
  private static final int ROUNDS_AT_CLOSE = 10;
  private static final int ASK_ROUNDS_AT_CLOSE = 300;
  private static final long LOOKUP_HELD_MILLIS = 30_000L;
  private static final int OTHER_PORT = 9;
  private static final int REFUSAL_BODY_LENGTH = "host not allowed by sandbox network policy\n".length();

  private static final ReportingResolver EVERY_HOST_ON_LOOPBACK = ReportedResolver.of((host, port, context, promise) ->
      promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))));

  private final List<String> diagnostics = new CopyOnWriteArrayList<>();

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void theStartedProxyRefusesAnAllowedHostThatResolvesToLoopback(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    try (RecordingUpstream upstream = RecordingUpstream.start()) {
      String request = "GET http://localhost:" + upstream.port() + "/v1/models HTTP/1.1\r\n"
          + "Host: localhost:" + upstream.port() + "\r\nConnection: close\r\n\r\n";
      HttpTester.Response refused;
      try (
          SandboxProxyServer proxy = connector.startAsTheLauncherDoes(
              socketDirectory,
              List.of(NetworkRule.allowHost("localhost", "the recording upstream")),
              diagnostics::add
          )
      ) {
        refused = HttpTester.parseResponse(connector.exchange(proxy, socketDirectory, request));
      }
      int reachedUpstreamWhenRefused = upstream.headers()
          .size();
      HttpTester.Response direct = HttpTester.parseResponse(directExchange(
          upstream.port(),
          "GET /v1/models HTTP/1.1\r\nHost: localhost:" + upstream.port() + "\r\nConnection: close\r\n\r\n"
      ));

      assertThat(refused.getStatus())
          .isEqualTo(HttpStatus.BAD_GATEWAY_502);
      assertThat(reachedUpstreamWhenRefused)
          .isZero();
      assertThat(direct.getStatus())
          .isEqualTo(HttpStatus.OK_200);
      assertThat(upstream.headers())
          .hasSize(1);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void theStartedProxyAnswersHostHeaderDisagreeingWithTheTargetWith400(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    HttpTester.Response disagreeing;
    HttpTester.Response agreeing;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        )
    ) {
      disagreeing = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "GET http://denied.example/v1/models HTTP/1.1\r\nHost: elsewhere.example\r\nConnection: close\r\n\r\n"
      ));
      agreeing = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "GET http://denied.example/v1/models HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
      ));
    }

    assertThat(disagreeing.getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(agreeing.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersJettysOwn502WithBodyNamingOnlyTheStatus(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("localhost", "refused at resolution")), socketDirectory
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://localhost:9/v1/models?api_key=probe-502 HTTP/1.1\r\n"
              + "Host: localhost:9\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_GATEWAY_502);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("502 Bad Gateway\n");
    assertThat(response)
        .doesNotContain("probe-502");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersJettysOwn400WithBodyNamingOnlyTheStatus(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://denied.example/v1/%2e%2e/models?api_key=probe-400 HTTP/1.1\r\n"
              + "Host: denied.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("400 Bad Request\n");
    assertThat(response)
        .doesNotContain("probe-400");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void forbidsCachingTheRefusalAndJettysOwnErrors(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    HttpTester.Response refusal;
    HttpTester.Response error;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        )
    ) {
      refusal = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
      ));
      error = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "GET http://denied.example/ HTTP/1.1\r\nHost: elsewhere.example\r\nConnection: close\r\n\r\n"
      ));
    }

    assertThat(refusal.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(refusal.get(HttpHeader.CACHE_CONTROL))
        .isEqualTo("must-revalidate,no-cache,no-store");
    assertThat(error.getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(error.get(HttpHeader.CACHE_CONTROL))
        .isEqualTo("must-revalidate,no-cache,no-store");
    assertThat(refusal.get(HttpHeader.CONTENT_TYPE))
        .isEqualTo("text/plain;charset=utf-8");
    assertThat(error.get(HttpHeader.CONTENT_TYPE))
        .isEqualTo("text/plain;charset=utf-8");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void closesTheConnectionAfterRefusingTunnelThatAskedForClose(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    RefusedTunnel refused = refusedTunnel(connector, List.of(NetworkRule.denyAll("nothing leaves")), socketDirectory,
        new SandboxSocketAddressResolver(), "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\nConnection: close\r\n\r\n");

    assertThat(HttpTester.parseResponse(refused.response())
        .getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertEndedThroughTheDrain(refused);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void closesTheConnectionAfterJettysOwnErrorOnTunnelThatAskedForClose(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    RefusedTunnel refused = refusedTunnel(connector, List.of(NetworkRule.denyAll("nothing leaves")), socketDirectory,
        new SandboxSocketAddressResolver(), "CONNECT denied.example:443 HTTP/1.1\r\nHost: elsewhere.example\r\nConnection: close\r\n\r\n");

    assertThat(HttpTester.parseResponse(refused.response())
        .getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertEndedThroughTheDrain(refused);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void closesTheConnectionAfterRefusingTunnelThatDidNotAskForClose(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    RefusedTunnel refused = refusedTunnel(connector, List.of(NetworkRule.denyAll("nothing leaves")), socketDirectory,
        new SandboxSocketAddressResolver(), "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n");

    assertThat(refused.head())
        .startsWith("HTTP/1.1 403 ")
        .contains("\r\nConnection: close\r\n");
    assertThat(refused.rest())
        .isEqualTo("host not allowed by sandbox network policy\n");
    assertEndedThroughTheDrain(refused);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void closesTheConnectionAfterJettysOwnErrorOnTunnelThatDidNotAskForClose(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    RefusedTunnel refused = refusedTunnel(connector, List.of(NetworkRule.denyAll("nothing leaves")), socketDirectory,
        new SandboxSocketAddressResolver(), "CONNECT denied.example:443 HTTP/1.1\r\nHost: elsewhere.example:443\r\n\r\n");

    assertThat(refused.head())
        .startsWith("HTTP/1.1 400 ")
        .contains("\r\nConnection: close\r\n");
    assertThat(refused.rest())
        .isEqualTo("400 Bad Request\n");
    assertEndedThroughTheDrain(refused);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void keepsTheConnectionOpenAfterRefusingForwardRequestThatDidNotAskForClose(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String first;
    String second;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send("GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n");
      first = conversation.readHead();
      conversation.input()
          .readNBytes(REFUSAL_BODY_LENGTH);
      conversation.send("GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n");
      second = conversation.readHead();
    }

    assertThat(first)
        .startsWith("HTTP/1.1 403 ")
        .doesNotContain("Connection: close");
    assertThat(second)
        .startsWith("HTTP/1.1 403 ");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersRefusalsAndErrorsWithNoServerOrDateHeader(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    List<HttpTester.Response> responses = new ArrayList<>();
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        )
    ) {
      for (String request : List.of(
          "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n",
          "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\nConnection: close\r\n\r\n",
          "GET http://denied.example/ HTTP/1.1\r\nHost: elsewhere.example\r\nConnection: close\r\n\r\n"
      )) {
        responses.add(HttpTester.parseResponse(connector.exchange(proxy, socketDirectory, request)));
      }
    }

    assertThat(responses)
        .extracting(HttpTester.Response::getStatus)
        .containsExactly(HttpStatus.FORBIDDEN_403, HttpStatus.FORBIDDEN_403, HttpStatus.BAD_REQUEST_400);
    assertThat(responses)
        .allSatisfy(response -> assertThat(headerNames(response))
            .doesNotContain("server", "date"));
    assertThat(responses)
        .allSatisfy(response -> assertThat(response.get(HttpHeader.CONTENT_LENGTH))
            .isEqualTo(String.valueOf(response.getContentBytes().length)));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersProxiedResponseWithNoServerOrDateTheUpstreamDidNotSend(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    HttpTester.Response response;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            EVERY_HOST_ON_LOOPBACK
        )
    ) {
      response = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "GET http://upstream.example:" + upstream.port() + "/v1 HTTP/1.1\r\n"
              + "Host: upstream.example:" + upstream.port() + "\r\nConnection: close\r\n\r\n"
      ));
    }

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(headerNames(response))
        .doesNotContain("server", "date", "via");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void tunnelsAnAllowedConnectToTheUpstreamItNames(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    HttpTester.Response tunnelled;
    int upstreamPort;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            EVERY_HOST_ON_LOOPBACK
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(
          "CONNECT upstream.example:" + upstream.port() + " HTTP/1.1\r\nHost: upstream.example:" + upstream.port()
              + "\r\n\r\n"
      );
      String established = conversation.readHead();
      upstreamPort = upstream.port();
      assertThat(established)
          .isEqualTo("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
      conversation.send(
          "GET /through-the-tunnel HTTP/1.1\r\nHost: upstream.example\r\nX-Tunnelled: yes\r\n"
              + "Connection: close\r\n\r\n"
      );
      tunnelled = HttpTester.parseResponse(conversation.readToEnd());
      assertThat(upstream.headers())
          .singleElement()
          .satisfies(headers -> assertThat(headers.get("X-Tunnelled"))
              .isEqualTo("yes"));
    }

    assertThat(tunnelled.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(diagnostics)
        .contains("CONNECT upstream.example:" + upstreamPort + " decision=ALLOW");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersAllowedTunnelWhoseTargetResolvesToLoopbackWith502(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String response;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("localhost", "refused at resolution")), socketDirectory
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "CONNECT localhost:" + upstream.port() + " HTTP/1.1\r\nHost: localhost:" + upstream.port() + "\r\n\r\n"
      );
      assertThat(upstream.headers())
          .isEmpty();
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_GATEWAY_502);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("502 Bad Gateway\n");
  }

  @ParameterizedTest
  @CsvSource({"TCP, HTTP/1.0", "TCP, HTTP/1.1", "UNIX_DOMAIN, HTTP/1.0", "UNIX_DOMAIN, HTTP/1.1"})
  void decidesAndForwardsOriginFormRequestAsItsAbsoluteForm(
      ProxyConnector connector,
      String version,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    String origin;
    String absolute;
    List<String> originConnects;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("upstream.example", 8080, "the one allowed target")),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        )
    ) {
      origin = connector.exchange(
          proxy, socketDirectory, "GET /v1 " + version + "\r\nHost: upstream.example:8080\r\nConnection: close\r\n\r\n"
      );
      originConnects = List.copyOf(connected);
      connected.clear();
      absolute = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://upstream.example:8080/v1 " + version + "\r\nHost: upstream.example:8080\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(originConnects)
        .containsExactly("upstream.example:8080");
    assertThat(connected)
        .isEqualTo(originConnects);
    assertThat(HttpTester.parseResponse(origin)
        .getStatus())
        .isEqualTo(HttpTester.parseResponse(absolute)
            .getStatus());
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void decidesOriginFormRequestOnTheHostItNames(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET /v1/models HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(httpLines())
        .containsExactly("HTTP GET http://denied.example/v1/models decision=DENY");
  }

  @Test
  void refusesOriginFormRequestWithNoHostBeforeAnyDecisionOrAsk(@TempDir Path socketDirectory) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    List<String> asked = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory, List.of(), Optional.of(recordingAllow(asked)), diagnostics::add, recordingAndFailing(connected)
        )
    ) {
      response = ProxyConnector.TCP.exchange(proxy, socketDirectory, "GET /v1/models HTTP/1.0\r\n\r\n");
      ProxyConnector.TCP.exchange(proxy, socketDirectory, "GET http://asked.example/v1/models HTTP/1.0\r\n\r\n");
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("host not allowed by sandbox network policy\n");
    assertThat(asked)
        .containsExactly("asked.example:80");
    assertThat(connected)
        .containsExactly("asked.example:80");
  }

  @ParameterizedTest
  @CsvSource({
      "origin, rebind.example, true", "absolute, rebind.example, true", "origin, 127.0.0.1, true",
      "absolute, 127.0.0.1, true", "absolute, localhost, true", "absolute, [::1], true",
      "absolute, 127.0.0.1, false", "absolute, 2130706433, false",
      "absolute, 127.1, false", "absolute, [::ffff:127.0.0.1], false"
  })
  void refusesRequestNamingTheProxyItselfBeforeAnyDecisionOrAsk(
      String form,
      String host,
      boolean onTheProxysPort,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    List<String> asked = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory, List.of(), Optional.of(recordingAllow(asked)), diagnostics::add, recordingAndFailing(connected)
        )
    ) {
      String authority = host + ":" + (onTheProxysPort ? proxy.port() : OTHER_PORT);
      String target = "origin".equals(form) ? "/v1" : "http://" + authority + "/v1";
      response = ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET " + target + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://asked.example/v1 HTTP/1.1\r\nHost: asked.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(diagnostics)
        .filteredOn(line -> !line.contains("asked.example") && line.startsWith("HTTP GET "))
        .singleElement()
        .asString()
        .endsWith(" refused=403 the target is the sandbox proxy itself");
    assertThat(asked)
        .containsExactly("asked.example:80");
    assertThat(connected)
        .containsExactly("asked.example:80");
  }

  @Test
  void answersOriginFormRequestWithNoHostOverTheUnixSocketWith400BeforeAnyHandlerRuns(@TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.UNIX_DOMAIN,
            List.of(NetworkRule.allowHost("*", "every host")),
            socketDirectory
        )
    ) {
      response = ProxyConnector.UNIX_DOMAIN.exchange(proxy, socketDirectory, "GET /v1/models HTTP/1.0\r\n\r\n");
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(httpLines())
        .singleElement()
        .asString()
        .isEqualTo("HTTP GET /v1/models refused=400 Bad Authority");
  }

  @Test
  void decidesEachPipelinedRequestOnItsOwnRequestTarget(@TempDir Path socketDirectory) throws Exception {
    String responses;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            EVERY_HOST_ON_LOOPBACK
        )
    ) {
      String absolute = "GET http://upstream.example:" + upstream.port() + "/v1 HTTP/1.1\r\n"
          + "Host: upstream.example:" + upstream.port() + "\r\n";
      responses = ProxyConnector.TCP.exchange(
          proxy,
          socketDirectory,
          absolute + "\r\n"
              + "GET /v1 HTTP/1.1\r\nHost: upstream.example:" + upstream.port() + "\r\n\r\n"
              + absolute + "Connection: close\r\n\r\n"
      );
      assertThat(upstream.headers())
          .hasSize(3);
    }

    assertThat(responses.lines()
        .filter(line -> line.startsWith("HTTP/1.1 ")))
        .containsExactly("HTTP/1.1 200 OK", "HTTP/1.1 200 OK", "HTTP/1.1 200 OK");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersJettysOwn504WithBodyNamingOnlyTheStatus(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "times out upstream")),
            socketDirectory,
            (host, port, context, promise) -> promise.failed(new TimeoutException("upstream too slow"))
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://upstream.example/v1?api_key=probe-504 HTTP/1.1\r\nHost: upstream.example\r\n"
              + "Connection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("504 Gateway Timeout\n");
    assertThat(response)
        .doesNotContain("probe-504");
    assertThat(diagnostics)
        .contains("HTTP GET http://upstream.example/v1 refused=504 no response within the idle timeout");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersJettysOwn431WithBodyNamingOnlyTheStatus(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://denied.example/v1 HTTP/1.1\r\nHost: denied.example\r\n"
              + "X-Large: probe-431" + "a".repeat(OVERSIZED) + "\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.REQUEST_HEADER_FIELDS_TOO_LARGE_431);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("431 Request Header Fields Too Large\n");
    assertThat(response)
        .doesNotContain("probe-431");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("headsJettyRefusesBesideAnother")
  void namesTheRefusedRequestOrNoTargetButNeverAnotherOnTheSameConnection(
      String name,
      String requests,
      List<String> lines,
      @TempDir Path socketDirectory
  ) throws Exception {
    int port;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, everyHostOn(upstream.port())
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, spelled(requests)
              .getBytes(StandardCharsets.ISO_8859_1)
      );
      port = proxy.port();
    }

    String listening = String.valueOf(port);
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .containsExactlyElementsOf(lines.stream()
            .map(line -> line.replace("{port}", listening))
            .toList());
  }

  static Stream<Arguments> headsJettyRefusesBesideAnother() {
    String later = "GET http://{ff}.example/ HTTP/1.1\r\nHost: {ff}.example\r\n\r\n";
    String allowed = "GET http://allowed.example/first HTTP/1.1\r\nHost: allowed.example\r\n";
    String noUtf8 = " refused=400 the request target is no valid UTF-8";
    return Stream.of(
        Arguments.of(
            "a field too long after a kept-alive request",
            allowed + "\r\nGET /second HTTP/1.1\r\nHost: allowed.example\r\nX-Big: " + "x".repeat(OVERSIZED) + "\r\n\r\n",
            List.of("HTTP GET /second refused=431 Request Header Fields Too Large")
        ),
        Arguments.of(
            "a target too long after a kept-alive request",
            allowed + "\r\nGET http://allowed.example/" + "p".repeat(OVERSIZED) + " HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
            List.of("HTTP GET http://allowed.example/" + "p".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - 26) + "... refused=414 URI Too Long")
        ),
        Arguments.of(
            "a port Jetty cannot read before a later head",
            "GET http://a-first.example:99999/ HTTP/1.1\r\nHost: a-first.example:99999\r\n\r\n" + later,
            List.of("HTTP GET http://a-first.example:99999/ refused=400 Bad port")
        ),
        Arguments.of(
            "two Host fields before a later head",
            "GET http://a-first.example/ HTTP/1.1\r\nHost: a-first.example\r\nHost: x.example\r\n\r\n" + later,
            List.of("HTTP GET http://a-first.example/ refused=400 Duplicate Host Header")
        ),
        Arguments.of(
            "a Host naming another host before a later head",
            "GET http://a-first.example/ HTTP/1.1\r\nHost: other.example\r\n\r\n" + later,
            List.of(
                "HTTP GET http://a-first.example/ refused=400 the Host header names another host than the request target",
                "HTTP GET http://\\xff.example/" + noUtf8
            )
        ),
        Arguments.of(
            "an expectation Jetty cannot meet before a later head",
            "GET http://a-first.example/ HTTP/1.1\r\nHost: a-first.example\r\nExpect: 100-nope\r\n\r\n" + later,
            List.of("HTTP GET http://a-first.example/ refused=417 Expectation Failed")
        ),
        Arguments.of(
            "a tunnel port Jetty cannot read after a body the raw layer cannot count",
            allowed + "Transfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n"
                + "CONNECT b-later.example:99999 HTTP/1.1\r\nHost: b-later.example:99999\r\n\r\n",
            List.of("HTTP <no target> refused=400 Bad port")
        ),
        Arguments.of(
            "a field too long after a body the raw layer cannot count",
            allowed + "Transfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n"
                + "GET /second HTTP/1.1\r\nHost: allowed.example\r\nX-Big: " + "x".repeat(OVERSIZED) + "\r\n\r\n",
            List.of("HTTP GET <no target> refused=431 Request Header Fields Too Large")
        ),
        Arguments.of(
            "a long target with a field too long after a body the raw layer cannot count",
            allowed + "Transfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n"
                + "GET http://allowed.example/" + "p".repeat(300) + " HTTP/1.1\r\nHost: allowed.example\r\nX-Big: "
                + "x".repeat(OVERSIZED) + "\r\n\r\n",
            List.of("HTTP GET <no target> refused=431 Request Header Fields Too Large")
        ),
        Arguments.of(
            "an HTTP/2 preface",
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            List.of("HTTP PRI * refused=426 Upgrade Required")
        ),
        Arguments.of(
            "a head led by a stray carriage return pipelined after a kept-alive request",
            allowed + "\r\n\r\r\nGET http://b-later.example:99999/ HTTP/1.1\r\nHost: b-later.example:99999\r\n\r\n",
            List.of("HTTP <no target> refused=400 Bad port")
        ),
        Arguments.of(
            "a head led by a stray carriage return with a port too large for an int after a kept-alive request",
            allowed + "\r\n\r\r\nGET http://b-later.example:4294967377/ HTTP/1.1\r\nHost: b-later.example:4294967377\r\n\r\n",
            List.of("HTTP <no target> refused=400 Bad Port")
        ),
        Arguments.of(
            "a request line with no target after a kept-alive request",
            allowed + "\r\nXYZ\r\n\r\n",
            List.of("HTTP XYZ <no target> refused=400 No URI")
        ),
        Arguments.of(
            "an unreadable host older than the heads the raw layer keeps",
            "GET http://{ff}c-ref.example/ HTTP/1.1\r\nHost: {ff}c-ref.example\r\n\r\n"
                + "GET http://z-later.example/ HTTP/1.1\r\nHost: z-later.example\r\n\r\n".repeat(80),
            List.of("HTTP <no target> refused=400 Bad authority")
        ),
        Arguments.of(
            "an HTTP/1.0 head with no field Jetty counts and refuses before any handler",
            "GET * HTTP/1.0\r\n\r\n" + later,
            List.of("HTTP GET * refused=400 Bad URI path")
        )
    );
  }

  @ParameterizedTest(name = "{0} over {1} then {4} later heads")
  @CsvSource(delimiter = '|', value = {
      "an absolute target naming the proxy | 127.0.0.1 | GET http://{own}/x HTTP/1.0 | HTTP GET http://{own}/x | 0",
      "an absolute target naming the proxy | 127.0.0.1 | GET http://{own}/x HTTP/1.0 | HTTP GET http://{own}/x | 70",
      "an absolute target naming the proxy with no path | 127.0.0.1 | GET http://{own} HTTP/1.0 | HTTP GET http://{own} | 0",
      "an absolute target naming the proxy with no path | 127.0.0.1 | GET http://{own} HTTP/1.0 | HTTP GET http://{own} | 70",
      "an origin-form target | 127.0.0.1 | GET /x HTTP/1.0 | HTTP GET /x | 0",
      "an origin-form target | 127.0.0.1 | GET /x HTTP/1.0 | HTTP GET /x | 70",
      "an asterisk | 127.0.0.1 | GET * HTTP/1.0 | HTTP GET * | 0",
      "an asterisk | 127.0.0.1 | GET * HTTP/1.0 | HTTP GET * | 70",
      "an absolute target naming the proxy | ::1 | GET http://{own}/x HTTP/1.0 | HTTP GET http://{own}/x | 0",
      "an absolute target naming the proxy | ::1 | GET http://{own}/x HTTP/1.0 | HTTP GET http://{own}/x | 70",
      "an absolute target naming the proxy with no path | ::1 | GET http://{own} HTTP/1.0 | HTTP GET http://{own} | 0",
      "an absolute target naming the proxy with no path | ::1 | GET http://{own} HTTP/1.0 | HTTP GET http://{own} | 70",
      "an origin-form target | ::1 | GET /x HTTP/1.0 | HTTP GET /x | 0",
      "an origin-form target | ::1 | GET /x HTTP/1.0 | HTTP GET /x | 70",
      "an asterisk | ::1 | GET * HTTP/1.0 | HTTP GET * | 0",
      "an asterisk | ::1 | GET * HTTP/1.0 | HTTP GET * | 70",
      "two spaces after the method | 127.0.0.1 | GET  /x HTTP/1.0 | HTTP GET /x | 0",
      "two spaces after the method | 127.0.0.1 | GET  /x HTTP/1.0 | HTTP GET /x | 70",
      "two spaces after the method | ::1 | GET  /x HTTP/1.0 | HTTP GET /x | 0",
      "two spaces around the target | 127.0.0.1 | GET  /x  HTTP/1.0 | HTTP GET /x | 0",
      "an asterisk after two spaces | 127.0.0.1 | GET  * HTTP/1.0 | HTTP GET * | 0",
      "an absolute target naming the proxy after two spaces | 127.0.0.1 | GET  http://{own} HTTP/1.0 | HTTP GET http://{own} | 0",
      "a scheme with no authority | 127.0.0.1 | GET http:/x HTTP/1.0 | HTTP GET http:/x | 0",
      "a scheme with no authority | ::1 | GET http:/x HTTP/1.0 | HTTP GET http:/x | 70",
      "a path of two slashes naming the proxy | 127.0.0.1 | GET //{own}/x HTTP/1.0 | HTTP GET //{own}/x | 0",
      "a scheme with an empty authority | 127.0.0.1 | GET http:// HTTP/1.0 | HTTP GET http:// | 0"
  })
  void namesaHeadWithNoHostByTheTargetItSentAndNeverByAnAddressJettyFilledIn(
      String name,
      String family,
      String requestLine,
      String subject,
      int laterHeads
  ) throws Exception {
    InetAddress loopback = InetAddress.ofLiteral(family);
    String later = "GET http://b-later.example/ HTTP/1.1\r\nHost: b-later.example\r\n\r\n".repeat(laterHeads);
    String own;
    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            loopback, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "sent", diagnostics::add
        );
        Socket client = new Socket(loopback, proxy.port())
    ) {
      own = (family.contains(":") ? "[" + family + "]" : family) + ":" + proxy.port();
      client.getOutputStream()
          .write((requestLine.replace("{own}", own) + "\r\n\r\n" + later)
              .getBytes(StandardCharsets.US_ASCII));
      client.getInputStream()
          .readAllBytes();
    }

    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .singleElement()
        .asString()
        .startsWith(subject.replace("{own}", own) + " ");
  }

  @Test
  void namesaPipelinedHeadAfterOneWithTwoSpacesBeforeItsVersionByWhatItSent() throws Exception {
    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            InetAddress.getLoopbackAddress(), List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "sent", diagnostics::add
        );
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      client.getOutputStream()
          .write("GET /a  HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /b HTTP/1.0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
      client.getInputStream()
          .readAllBytes();
    }

    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .satisfiesExactly(
            line -> assertThat(line)
                .startsWith("HTTP GET /a "),
            line -> assertThat(line)
                .startsWith("HTTP GET /b ")
        );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("requestLinesJettyAccepts")
  void namesEveryRequestLineJettyAcceptsByTheTargetItSentWhateverItsSpacing(String head, String subject) throws Exception {
    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            InetAddress.getLoopbackAddress(), List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "sent", diagnostics::add
        );
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      client.getOutputStream()
          .write(head.getBytes(StandardCharsets.US_ASCII));
      client.getInputStream()
          .readAllBytes();
    }

    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .singleElement()
        .asString()
        .startsWith(subject + " ");
  }

  static Stream<Arguments> requestLinesJettyAccepts() {
    Map<String, List<String>> named = Map.of(
        "/x", List.of("/x", "http://a.example/x"),
        "*", List.of("*", "*"),
        "http://a.example", List.of("http://a.example", "http://a.example"),
        "http://a.example/x?q=1", List.of("http://a.example/x", "http://a.example/x"),
        "http:/x", List.of("http:/x", "http://a.example/x"),
        "//a.example/x", List.of("//a.example/x", "//a.example/x"),
        "x", List.of("x", "x")
    );
    List<Arguments> rows = new ArrayList<>();
    named.forEach((target, names) -> {
      for (String before : List.of(" ", "  ", "   ")) {
        for (String after : List.of(" ", "  ")) {
          String requestLine = "GET" + before + target + after + "HTTP/1.0\r\n";
          rows.add(Arguments.of(requestLine + "\r\n", "HTTP GET " + names.get(0)));
          rows.add(Arguments.of(requestLine + "Host: a.example\r\n\r\n", "HTTP GET " + names.get(1)));
        }
      }
    });
    return rows.stream();
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a Host naming the proxy | GET http://{own}/a/%2e%2e/b HTTP/1.0\\r\\nHost: {own}\\r\\n\\r\\n",
      "no Host | GET http://{own}/a/%2e%2e/b HTTP/1.0\\r\\n\\r\\n",
      "an origin-form target with a Host naming the proxy | GET /a/%2e%2e/b HTTP/1.0\\r\\nHost: {own}\\r\\n\\r\\n"
  })
  void keepsaClientsOwnSpellingOfTheProxysAddressInaHeadOlderThanTheKeptHeads(
      String name,
      String head,
      @TempDir Path socketDirectory
  ) throws Exception {
    String later = "GET http://b-later.example/ HTTP/1.1\r\nHost: b-later.example\r\n\r\n".repeat(70);
    String own;
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, EVERY_HOST_ON_LOOPBACK
        )
    ) {
      own = "127.0.0.1:" + proxy.port();
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, (head.replace("\\r\\n", "\r\n")
              .replace("{own}", own) + later)
              .getBytes(StandardCharsets.ISO_8859_1)
      );
    }

    String written = head.startsWith("GET /") ? "/a/%2e%2e/b" : "http://" + own + "/a/%2e%2e/b";
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .containsExactly("HTTP GET " + written + " refused=400 Ambiguous URI path segment");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("headsCarryingUserInfo")
  void writesNoUserInfoaClientSentAndMarksWhereItWas(ProxyConnector connector, String name, String sent, @TempDir Path socketDirectory)
      throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, EVERY_HOST_ON_LOOPBACK
        )
    ) {
      if (name.startsWith("ended inside")) {
        endedInside(connector, proxy, socketDirectory, sent);
      } else {
        connector.exchange(proxy, socketDirectory, sent);
      }
    }

    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .isNotEmpty()
        .noneMatch(line -> line.contains("pw"))
        .anyMatch(line -> line.contains("<user info>@") || name.endsWith("which no line names"));
  }

  private static void endedInside(ProxyConnector connector, SandboxProxyServer proxy, Path socketDirectory, String sent)
      throws Exception {
    if (connector == ProxyConnector.TCP) {
      try (Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())) {
        client.getOutputStream()
            .write(sent.getBytes(StandardCharsets.US_ASCII));
        client.shutdownOutput();
        client.getInputStream()
            .readAllBytes();
      }
    } else {
      try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
        conversation.send(sent);
      }
    }
    TimeUnit.MILLISECONDS.sleep(USER_INFO_SETTLE_MILLIS);
  }

  static Stream<Arguments> headsCarryingUserInfo() {
    String later = "GET http://b-later.example/ HTTP/1.1\r\nHost: b-later.example\r\n\r\n".repeat(80);
    Map<String, String> shapes = new TreeMap<>(Map.of(
        "an absolute target", "GET http://u:pw@a.example/x HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n",
        "an absolute target older than the kept heads",
        "GET http://u:pw@a.example/x HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n" + later,
        "an absolute target with a port too large for an int", "GET http://u:pw@a.example:4294967377/x HTTP/1.0\r\n\r\n",
        "a CONNECT target", "CONNECT u:pw@a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "a Host field, which no line names", "GET /x HTTP/1.1\r\nHost: u:pw@a.example\r\n\r\n",
        "an absolute target with no Host", "GET http://u:pw@a.example/x HTTP/1.0\r\n\r\n",
        "ended inside a head", "GET http://u:pw@a.example/x HTTP/1.1\r\nHost: a.ex"
    ));
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> shapes.entrySet()
            .stream()
            .map(shape -> Arguments.of(connector, shape.getKey(), shape.getValue())));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("bytesThatCanStartNoHead")
  void answersBytesThatCanStartNoHeadWithOne400AndOneLineAtOnceAndClosesOnceItsClientCloses(
      ProxyConnector connector,
      String name,
      byte[] sent,
      String named,
      @TempDir Path socketDirectory
  ) throws Exception {
    Server server = new Server();
    String answer;
    long answeredAfterMillis;
    long closedAfterMillis;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add, EVERY_HOST_ON_LOOPBACK,
            server
        )
    ) {
      long started = System.nanoTime();
      try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
        conversation.send(sent);
        answer = conversation.readToEnd();
        answeredAfterMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
      }
      long closing = System.nanoTime();
      Connector listener = server.getConnectors()[0];
      while (!listener.getConnectedEndPoints()
          .isEmpty() && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closing) < 2 * ANSWERED_AT_ONCE_MILLIS) {
        TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
      }
      closedAfterMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closing);
    }

    assertThat(answer)
        .startsWith("HTTP/1.1 400 ")
        .containsOnlyOnce("HTTP/1.1 ");
    assertThat(answeredAfterMillis)
        .isLessThan(ANSWERED_AT_ONCE_MILLIS);
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .singleElement()
        .asString()
        .startsWith(named + " refused=400 ");
    assertThat(closedAfterMillis)
        .isLessThan(ANSWERED_AT_ONCE_MILLIS);
  }

  static Stream<Arguments> bytesThatCanStartNoHead() {
    byte[] clientHello = new byte[517];
    System.arraycopy(new byte[] {0x16, 0x03, 0x01, 0x02, 0x00, 0x01}, 0, clientHello, 0, 6);
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(connector, "a TLS ClientHello", clientHello, "HTTP <no target>"),
            Arguments.of(
                connector, "a TLS ClientHello whose random bytes hold a space and a line feed", clientHelloWithaSpaceAndaLineFeed(),
                "HTTP <no target>"
            ),
            Arguments.of(connector, "the first byte of a TLS record alone", new byte[] {0x16}, "HTTP <no target>"),
            Arguments.of(
                connector, "an SSH banner", "SSH-2.0-OpenSSH_9.9\r\n".getBytes(StandardCharsets.ISO_8859_1),
                "HTTP SSH-2.0-OpenSSH_9.9 <no target>"
            ),
            Arguments.of(
                connector, "a request line with a control byte", ("GET /x" + (char) 1 + " HTTP/1.1\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1), "HTTP GET /x\\x01"
            ),
            Arguments.of(
                connector, "a control byte after a target's authority with user info",
                ("GET http://u:FAKE-DECOY-NOT-REAL-aaaa@a.example:9871/x" + (char) 1 + "?token=FAKE-DECOY-NOT-REAL-aaaa")
                    .getBytes(StandardCharsets.ISO_8859_1), "HTTP <no target>"
            ),
            Arguments.of(
                connector, "a control byte in the version after a target whose authority the layer rewrites",
                ("GET http://faß.example/x HT" + (char) 1)
                    .getBytes(StandardCharsets.UTF_8), "HTTP <no target>"
            ),
            Arguments.of(
                connector, "a control byte in the version of a CONNECT", ("CONNECT a.example:443 HT" + (char) 1)
                    .getBytes(StandardCharsets.ISO_8859_1), "HTTP <no target>"
            )
        ));
  }

  static byte[] clientHelloWithaSpaceAndaLineFeed() {
    ByteArrayOutputStream hello = new ByteArrayOutputStream();
    hello.writeBytes(new byte[] {0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, (byte) 0xfc, 0x03, 0x03});
    hello.writeBytes(new byte[] {(byte) 0xa7, (byte) 0x91, ' ', 'r', '@', (byte) 0xe4, '\n', 'k'});
    for (int random = 0; random < 200; random++) {
      hello.write(0x80 + random % 64);
    }
    return hello.toByteArray();
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("headsHandedOnEarly")
  void namesaHeadHandedOnEarlyAsItsWholeArrivalOnceItsRequestLineEndedAndNoTargetBefore(
      ProxyConnector connector,
      String name,
      String head,
      String beforeItsRequestLineEnds,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> lines = new ArrayList<>();
    try (SandboxProxyServer proxy = startedProxy(connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory,
        EVERY_HOST_ON_LOOPBACK)) {
      for (String sent : List.of(head + "\r\n", head, beforeItsRequestLineEnds)) {
        long before = writtenLineCount();
        connector.exchange(proxy, socketDirectory, sent.getBytes(StandardCharsets.ISO_8859_1));
        awaitTrue(() -> writtenLineCount() > before);
        List<String> written = writtenLines();
        lines.add(written.get((int) before));
      }
    }

    assertThat(lines.get(1))
        .isEqualTo(lines.getFirst());
    assertThat(lines.get(2))
        .startsWith("HTTP ")
        .contains(" " + RawRequestHead.NO_TARGET + " refused=400 ");
  }

  static Stream<Arguments> headsHandedOnEarly() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(
                connector, "a control byte in the target", "GET /x" + (char) 1 + " HTTP/1.1\r\nHost: a.example\r\n", "GET /x" + (char) 1
            ),
            Arguments.of(
                connector, "a control byte in a later field", "GET http://a.example/ HTTP/1.1\r\nX: a" + (char) 1 + "\r\n",
                "GET /b" + (char) 1
            ),
            Arguments.of(
                connector, "a Host the layer cannot read", "GET http://a.example/ HTTP/1.1\r\nHost: a" + (char) 0xff + ".example\r\nX: y\r\n",
                "GET /" + (char) 1
            ),
            Arguments.of(
                connector, "a control byte before a Host the layer cannot read",
                "GET http://a.example/ HTTP/1.1\r\nX: a" + (char) 1 + "\r\nHost: a" + (char) 0xff + ".example\r\n", "GET /" + (char) 1
            )
        ));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("headsThatArriveInParts")
  void answersaHeadThatArrivesInPartsAsItAnswersItWhole(
      ProxyConnector connector,
      String name,
      String head,
      @TempDir Path socketDirectory
  ) throws Exception {
    byte[] wire = head.getBytes(StandardCharsets.UTF_8);
    int afterTheRequestLine = head.substring(0, head.indexOf("\r\n") + 2)
        .getBytes(StandardCharsets.UTF_8).length;
    List<List<String>> answers = new ArrayList<>();
    try (SandboxProxyServer proxy = connector.start(socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(),
        diagnostics::add, (host, port, context, promise) -> promise.failed(new UnknownHostException("no lookup")))) {
      for (int at : List.of(wire.length, afterTheRequestLine, wire.length - 2)) {
        long linesBefore = writtenLineCount();
        String statusLine;
        try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
          conversation.send(Arrays.copyOfRange(wire, 0, at));
          if (at < wire.length) {
            TimeUnit.MILLISECONDS.sleep(SLOW_PART_MILLIS);
            conversation.send(Arrays.copyOfRange(wire, at, wire.length));
          }
          String answer = conversation.readHead();
          statusLine = answer.substring(0, Math.max(0, answer.indexOf("\r\n")));
        }
        int expected = answers.isEmpty() ? 1 : answers.getFirst()
            .size() - 1;
        long waiting = System.nanoTime();
        while (writtenLineCount() - linesBefore < expected
            && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - waiting) < ANSWERED_AT_ONCE_MILLIS) {
          TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
        }
        TimeUnit.MILLISECONDS.sleep(SLOW_PART_MILLIS);
        List<String> answered = new ArrayList<>(List.of(statusLine));
        List<String> written = writtenLines();
        answered.addAll(written.subList((int) linesBefore, written.size()));
        answers.add(answered);
      }
    }

    assertThat(answers.getFirst())
        .hasSizeGreaterThan(1);
    assertThat(answers)
        .containsOnly(answers.getFirst());
  }

  private List<String> writtenLines() {
    return diagnostics.stream()
        .filter(line -> !line.startsWith("proxy "))
        .toList();
  }

  private long writtenLineCount() {
    return diagnostics.stream()
        .filter(line -> !line.startsWith("proxy "))
        .count();
  }

  static Stream<Arguments> headsThatArriveInParts() {
    Map<String, String> heads = new TreeMap<>(Map.of(
        "a Host field in UTF-8", "GET http://xn--fa-hia.example/v1 HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n",
        "a target and a Host field in UTF-8", "GET http://faß.example/v1 HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n",
        "an escaped target with a Host field in UTF-8",
        "GET http://fa%C3%9F.example/v1 HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n",
        "a target in UTF-8 and no Host field", "GET http://faß.example/v1 HTTP/1.1\r\nConnection: close\r\n\r\n",
        "a CONNECT target in UTF-8", "CONNECT faß.example:443 HTTP/1.1\r\nHost: faß.example:443\r\n\r\n",
        "a Host field in UTF-8 with a port", "GET http://faß.example:8080/v1 HTTP/1.1\r\nHost: faß.example:8080\r\nConnection: close\r\n\r\n",
        "an escaped Host field", "GET http://fa%C3%9F.example/v1 HTTP/1.1\r\nHost: fa%C3%9F.example\r\nConnection: close\r\n\r\n",
        "an upper case Host field in UTF-8",
        "GET http://FAß.EXAMPLE/v1 HTTP/1.1\r\nHost: FAß.EXAMPLE\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        "ASCII alone", "GET http://plain.example/v1 HTTP/1.1\r\nHost: plain.example\r\nConnection: close\r\n\r\n"
    ));
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> heads.entrySet()
            .stream()
            .map(head -> Arguments.of(connector, head.getKey(), head.getValue())));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void handsOnEarlyWhatTheConnectionsComplianceRefusesAndNothingItAccepts(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String withoutVersion;
    String endedByBareLineFeeds;
    try (SandboxProxyServer proxy = connector.start(socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(),
        diagnostics::add, (host, port, context, promise) -> promise.failed(new UnknownHostException("no lookup")))) {
      try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
        conversation.send("GET /x\r\n");
        withoutVersion = conversation.readHead();
      }
      try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
        conversation.send("GET http://a.example/x HTTP/1.1\nHost: a.example\nConnection: close\n");
        TimeUnit.MILLISECONDS.sleep(SLOW_PART_MILLIS);
        conversation.send("\n");
        endedByBareLineFeeds = conversation.readHead();
      }
    }

    assertThat(withoutVersion)
        .startsWith("HTTP/1.1 505 ");
    assertThat(endedByBareLineFeeds)
        .startsWith("HTTP/1.1 502 ");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "GET http://a.example:4294967377/x HTTP/1.1\\r\\nHost: a.example:4294967377 | HTTP GET http://a.example:4294967377/x",
      "GET http://u@[2001:db8::8]:4294967377/x HTTP/1.0 | HTTP GET http://<user info>@[2001:db8::8]:4294967377/x",
      "GET http://u:4294967377@a.example:81/x HTTP/1.0 | HTTP GET http://<user info>@a.example:81/x",
      "CONNECT [2001:db8::8]:+81 HTTP/1.1\\r\\nHost: 2001:db8::8:+81 | CONNECT [2001:db8::8]:+81"
  })
  void namesaRefusedHeadOlderThanTheKeptHeadsByWhatItsClientWroteNeverByJettysReading(
      String head,
      String subject,
      @TempDir Path socketDirectory
  ) throws Exception {
    String later = "GET http://denied.example/y HTTP/1.1\r\nHost: denied.example\r\n\r\n".repeat(80);
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, EVERY_HOST_ON_LOOPBACK
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, (head.replace("\\r\\n", "\r\n") + "\r\n\r\n" + later)
              .getBytes(StandardCharsets.ISO_8859_1)
      );
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .singleElement()
        .asString()
        .startsWith(subject + " refused=400 ");
  }

  @ParameterizedTest(name = "{0} then {1} later heads")
  @MethodSource("connectorsAndLaterHeads")
  void writesNoFragmentInTheLineOfaRefusedHeadKeptOrOlderThanTheKeptHeads(
      ProxyConnector connector,
      int laterHeads,
      @TempDir Path socketDirectory
  ) throws Exception {
    String later = "GET http://denied.example/y HTTP/1.1\r\nHost: denied.example\r\n\r\n".repeat(laterHeads);
    List<NetworkRule> rules = List.of(
        new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"), NetworkRule.allowHost("*", "every host")
    );
    try (SandboxProxyServer proxy = startedProxy(connector, rules, socketDirectory, EVERY_HOST_ON_LOOPBACK)) {
      connector.exchange(proxy, socketDirectory, ("GET http://a.example/x#fragment-decoy HTTP/1.1\r\n\r\n" + later)
          .getBytes(StandardCharsets.ISO_8859_1));
      awaitTrue(() -> diagnostics.stream()
          .anyMatch(line -> line.contains(" refused=")));
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .singleElement()
        .asString()
        .startsWith("HTTP GET http://a.example/x refused=400 ")
        .doesNotContain("fragment-decoy");
  }

  static Stream<Arguments> connectorsAndLaterHeads() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(Arguments.of(connector, 0), Arguments.of(connector, 80)));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("headsTheForwardHandlerRefusesForTheirPort")
  void namesaHeadTheForwardHandlerRefusesForItsPortByWhatItsClientWroteWhenItIsOlderThanTheKeptHeads(
      ProxyConnector connector,
      String head,
      String written,
      @TempDir Path socketDirectory
  ) throws Exception {
    String later = "GET http://denied.example/y HTTP/1.1\r\nHost: denied.example\r\n\r\n".repeat(80);
    List<NetworkRule> rules = List.of(
        new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"), NetworkRule.allowHost("*", "every host")
    );
    try (SandboxProxyServer proxy = startedProxy(connector, rules, socketDirectory, EVERY_HOST_ON_LOOPBACK)) {
      connector.exchange(proxy, socketDirectory, (head + later)
          .getBytes(StandardCharsets.ISO_8859_1));
      awaitTrue(() -> diagnostics.stream()
          .anyMatch(line -> line.contains(" refused=")));
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .singleElement()
        .asString()
        .isEqualTo("HTTP " + written + " refused=400 " + RefusalReason.BAD_PORT);
  }

  static Stream<Arguments> headsTheForwardHandlerRefusesForTheirPort() {
    Map<String, String> heads = new TreeMap<>(Map.of(
        "GET http://a.example:4294967377/x HTTP/1.0\r\n\r\n", "GET http://a.example:4294967377/x",
        "GET http://[2001:db8::8]:4294967377/x HTTP/1.0\r\n\r\n", "GET http://[2001:db8::8]:4294967377/x",
        "POST http://a.example:4294967377/x HTTP/1.0\r\nContent-Length: 0\r\n\r\n", "POST http://a.example:4294967377/x",
        "GET http://a.example:18446744073709551697/x HTTP/1.0\r\n\r\n", "GET http://a.example:18446744073709551697/x"
    ));
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> heads.entrySet()
            .stream()
            .map(head -> Arguments.of(connector, head.getKey(), head.getValue())));
  }

  @ParameterizedTest(name = "{0} then {2} later heads")
  @MethodSource("headsWithNoHostJettyRefusesBeforeAnyHandler")
  void namesaHeadWithNoHostJettyRefusesByItsPathWhetherOrNotItIsStillKept(String head, String subject, int laterHeads)
      throws Exception {
    String later = "GET http://b-later.example/ HTTP/1.1\r\nHost: b-later.example\r\n\r\n".repeat(laterHeads);
    PacedOutcome outcome = PacedClient.exchange(List.of(NetworkRule.allowHost("*", "every host")), List.of(head + later));

    assertThat(outcome.refusals())
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith(subject + " refused=400 ")
            .doesNotContain("127.0.0.1"));
  }

  @ParameterizedTest(name = "then {0} later heads")
  @ValueSource(ints = {0, 70})
  void namesaHeadWithaHostJettyRefusesBeforeFillingItsAuthorityByWhatItSent(int laterHeads) throws Exception {
    String later = "GET http://b-later.example/ HTTP/1.1\r\nHost: b-later.example\r\n\r\n".repeat(laterHeads);
    PacedOutcome outcome = PacedClient.exchange(
        List.of(NetworkRule.allowHost("*", "every host")),
        List.of("GET /x HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n" + later)
    );

    assertThat(outcome.refusals())
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("HTTP GET /x refused=400 "));
  }

  static Stream<Arguments> headsWithNoHostJettyRefusesBeforeAnyHandler() {
    return Stream.of(
            Arguments.of("GET * HTTP/1.0\r\n\r\n", "HTTP GET *"),
            Arguments.of("GET * HTTP/1.0\r\nX-A: a\r\n\r\n", "HTTP GET *"),
            Arguments.of("GET /a/%2e%2e/b HTTP/1.0\r\n\r\n", "HTTP GET /a/%2e%2e/b"),
            Arguments.of("GET /a%2fb HTTP/1.0\r\n\r\n", "HTTP GET /a%2fb"),
            Arguments.of("GET http://a.example HTTP/1.0\r\nX\\Y: z\r\n\r\n", "HTTP GET http://a.example")
        )
        .flatMap(row -> Stream.of(0, 70)
            .map(laterHeads -> Arguments.of(row.get()[0], row.get()[1], laterHeads)));
  }

  @ParameterizedTest(name = "{0} later heads")
  @CsvSource({
      "63, HTTP GET http://\\xffbad.example/ refused=400 the request target is no valid UTF-8",
      "64, HTTP <no target> refused=400 Bad authority"
  })
  void keepsTheSixtyFourMostRecentHeadsItReadAndNoOlder(int laterHeads, String line, @TempDir Path socketDirectory)
      throws Exception {
    String later = "GET http://b-later.example/ HTTP/1.1\r\nHost: b-later.example\r\n\r\n".repeat(laterHeads);
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, EVERY_HOST_ON_LOOPBACK
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, spelled("GET http://{ff}bad.example/ HTTP/1.1\r\nHost: {ff}bad.example\r\n\r\n" + later)
              .getBytes(StandardCharsets.ISO_8859_1)
      );
    }

    assertThat(diagnostics)
        .filteredOn(written -> written.contains(" refused="))
        .containsExactly(line);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("headsJettyCountsAndRefusesBeforeAnyHandler")
  void namesaHeadJettyCountedAndRefusedBeforeAnyHandlerWithTheStatusItWroteAndNeverTheHeadAfterIt(
      String name,
      List<String> writes,
      List<String> statuses
  ) throws Exception {
    PacedOutcome outcome = PacedClient.exchange(List.of(NetworkRule.allowHost("*", "every host")), writes);

    assertThat(outcome.statuses())
        .isEqualTo(statuses);
    assertThat(outcome.refusals())
        .singleElement()
        .satisfies(line -> assertThat(line)
            .contains(" refused=400 ")
            .doesNotContain("b-later")
            .doesNotContain("allowed.example"));
  }

  static Stream<Arguments> headsJettyCountsAndRefusesBeforeAnyHandler() {
    String later = "GET http://b-later.example/ HTTP/1.1\r\nHost: b-later.example\r\n\r\n";
    String allowed = "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
    Map<String, String> refused = new TreeMap<>(Map.of(
        "an HTTP/1.0 asterisk with no field", "GET * HTTP/1.0\r\n\r\n",
        "an HTTP/1.0 dot segment with no field", "GET http://a-first.example/a/%2e%2e/b HTTP/1.0\r\n\r\n",
        "an HTTP/1.0 encoded slash with no field", "GET http://a-first.example/a%2fb HTTP/1.0\r\n\r\n",
        "an HTTP/1.0 empty segment with no field", "GET http://a-first.example//x HTTP/1.0\r\n\r\n",
        "an HTTP/1.0 encoded backslash with no field", "GET http://a-first.example/a%5cb HTTP/1.0\r\n\r\n",
        "an HTTP/1.0 asterisk with one field", "GET * HTTP/1.0\r\nX-A: a\r\n\r\n",
        "an HTTP/1.0 dot segment with one field", "GET http://a-first.example/a/%2e%2e/b HTTP/1.0\r\nX-A: a\r\n\r\n",
        "an HTTP/1.1 asterisk with a Host", "GET * HTTP/1.1\r\nHost: a-first.example\r\n\r\n"
    ));
    Stream<Arguments> pipelined = refused.entrySet()
        .stream()
        .map(row -> Arguments.of(
            row.getKey() + " before a later head", List.of(row.getValue() + later),
            row.getValue()
                .contains("HTTP/1.1") ? List.of("400", "200") : List.of("400")
        ));
    Stream<Arguments> keptAlive = Stream.of("an HTTP/1.0 asterisk with no field", "an HTTP/1.0 dot segment with no field")
        .map(row -> Arguments.of(
            row + " after a kept-alive request and before a later head", List.of(allowed, refused.get(row) + later), List.of("200", "400")
        ));
    return Stream.concat(pipelined, keptAlive);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("headsBesideaRefusedOne")
  void namesOnlyTheRefusedHeadOrNoTargetWhateverHeadsCameBeforeOrAfterIt(
      String name,
      List<String> writes,
      String refused,
      List<String> otherHeads
  ) throws Exception {
    PacedOutcome outcome = PacedClient.exchange(rulesDenyingOneHost(), writes.stream()
        .map(SandboxProxyServerTest::spelled)
        .toList());

    assertThat(outcome.refusals())
        .allSatisfy(line -> assertThat(otherHeads)
            .noneMatch(line::contains));
    assertThat(outcome.refusals())
        .first()
        .satisfies(line -> assertThat(line)
            .containsAnyOf(refused, "<no target>"));
  }

  @Test
  void namesNoOtherHeadWhenJettyDropsWhatFollowsAnUploadThatExpecteda100() throws Exception {
    PacedOutcome outcome = PacedClient.exchange(rulesDenyingOneHost(), List.of(
        "POST http://a-ok.example/ HTTP/1.1\r\nHost: a-ok.example\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello"
            + "GET http://c-ref.example:99999/ HTTP/1.1\r\nHost: c-ref.example:99999\r\n\r\n"
            + "GET http://z-later.example/ HTTP/1.1\r\nHost: z-later.example\r\n\r\n"
    ));

    assertThat(outcome.lines())
        .noneMatch(line -> line.contains("z-later"))
        .noneMatch(line -> line.contains("a-ok") && line.contains(" refused="));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("headsNearJettysHeaderLimitBeforeaRefusedOne")
  void namesTheHeadWhoseRefusalTheLineCarriesNearJettysHeaderLimit(
      String name,
      List<String> writes,
      Map<String, String> headByStatus,
      List<String> otherHeads
  ) throws Exception {
    PacedOutcome outcome = PacedClient.exchange(rulesDenyingOneHost(), writes.stream()
        .map(SandboxProxyServerTest::spelled)
        .toList());

    assertThat(outcome.refusals())
        .isNotEmpty()
        .allSatisfy(line -> {
          String status = line.replaceFirst("^.* refused=(\\S+) .*$", "$1");
          String head = headByStatus.get(status);
          assertThat(line)
              .containsAnyOf(head, "<no target>");
          assertThat(Stream.concat(otherHeads.stream(), headByStatus.values()
                  .stream())
              .filter(other -> !other.equals(head)))
              .noneMatch(line::contains);
        });
  }

  private static List<NetworkRule> rulesDenyingOneHost() {
    return List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "deny"), NetworkRule.allowHost("*", "every host"));
  }

  static Stream<Arguments> headsBesideaRefusedOne() {
    String ok = "GET http://a-ok.example/ HTTP/1.1\r\nHost: a-ok.example\r\n\r\n";
    String later = "GET http://z-later.example/ HTTP/1.1\r\nHost: z-later.example\r\n\r\n";
    String badPort = "GET http://c-ref.example:99999/ HTTP/1.1\r\nHost: c-ref.example:99999\r\n\r\n";
    String inBody = "GET http://z-in-body.example:99999/ HTTP/1.1\r\nHost: z\r\n\r\n";
    List<String> notRefused = List.of("a-ok", "z-later", "z-in-body");
    String allowed = "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
    String unreadableLater = "GET http://{ff}.example/ HTTP/1.1\r\nHost: {ff}.example\r\n\r\n";
    List<String> neither = List.of("xff", "allowed");
    String preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    String h2c = "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n";
    return Stream.of(
        Arguments.of("a field Jetty refuses in a head after a kept-alive request", List.of(
            ok, "GET http://c-ref.example/ HTTP/1.1\r\nHost: c-ref.example\r\nbad field: x\r\n", "\r\n" + later
        ), "c-ref", notRefused),
        Arguments.of("a request line Jetty refuses before its head ends", List.of(
            ok + "G{1}T http://c-ref.example/ HTTP/1.1\r\n", "Host: c-ref.example\r\n\r\n" + later
        ), "c-ref", notRefused),
        Arguments.of("a head split inside its target", List.of(
            ok + "GET http://c-r", "ef.example:99999/ HTTP/1.1\r\nHost: c-ref.example:99999\r\n\r\n" + later
        ), "c-ref", notRefused),
        Arguments.of("a head split inside its blank line", List.of(
            ok + badPort.substring(0, badPort.length() - 1), "\n" + later
        ), "c-ref", notRefused),
        Arguments.of("a refused head after an h2c upgrade request", List.of(
            "GET http://a-ok.example/ HTTP/1.1\r\nHost: a-ok.example\r\n" + h2c, badPort + later
        ), "c-ref", notRefused),
        Arguments.of("a refused head carrying an upgrade with no Connection field", List.of(
            ok + "GET http://c-ref.example/ HTTP/1.1\r\nHost: c-ref.example\r\nUpgrade: h2c\r\n\r\n" + later
        ), "c-ref", notRefused),
        Arguments.of("an HTTP/2 preface after a kept-alive request", List.of(ok, preface + later), "PRI *", notRefused),
        Arguments.of("a field too long after a kept-alive request", List.of(
            ok, "GET http://c-ref.example/ HTTP/1.1\r\nHost: c-ref.example\r\nX-Big: " + "x".repeat(OVERSIZED) + "\r\n\r\n" + later
        ), "c-ref", notRefused),
        Arguments.of("a target too long after a kept-alive request", List.of(
            ok, "GET http://c-ref.example/" + "p".repeat(OVERSIZED) + " HTTP/1.1\r\nHost: c-ref.example\r\n\r\n" + later
        ), "c-ref", notRefused),
        Arguments.of("a refused head after a kept-alive chunked HTTP/1.0 upload", List.of(
            "POST http://a-ok.example/ HTTP/1.0\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            badPort + later
        ), "c-ref", notRefused),
        Arguments.of("a carriage return Jetty reads as a bad line end before a refused head", List.of(
            ok, "\r\r\n" + badPort + later
        ), "c-ref", notRefused),
        Arguments.of(
            "a refused head ending its lines with a bare line feed", List.of(ok, badPort.replace("\r\n", "\n") + later), "c-ref", notRefused
        ),
        Arguments.of("empty lines before a refused head", List.of(ok, "\r\n\r\n\r\n" + badPort + later), "c-ref", notRefused),
        Arguments.of("a refused head after a denied upload whose body reads like a head", List.of(
            "POST http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nContent-Length: " + inBody.length() + "\r\n\r\n" + inBody + badPort + later
        ), "c-ref", notRefused),
        Arguments.of("an HTTP/1.0 dot segment with no field before 80 later heads", List.of(
            "GET http://c-ref.example/a/%2e%2e/b HTTP/1.0\r\n\r\n" + later.repeat(80)
        ), "c-ref", notRefused),
        Arguments.of("an unreadable host before 80 later heads", List.of(
            "GET http://{ff}c-ref.example/ HTTP/1.1\r\nHost: {ff}c-ref.example\r\n\r\n" + later.repeat(80)
        ), "c-ref", notRefused),
        Arguments.of("an HTTP/1.0 empty segment with no field after a kept-alive request", List.of(
            ok, "GET http://c-ref.example//x HTTP/1.0\r\n\r\n" + later
        ), "c-ref", notRefused),
        Arguments.of("an HTTP/1.0 asterisk with no field after two kept-alive requests", List.of(
            ok, ok, "GET * HTTP/1.0\r\n\r\n" + later
        ), "GET *", notRefused),
        Arguments.of("a bad port in a head split inside its version", List.of(
            "GET http://c-split.example:99999/ HTT", "P/1.1\r\nHost: c-split.example:99999\r\n\r\n" + unreadableLater
        ), "c-split", neither),
        Arguments.of("a bad port in a head split inside its port after an allowed one", List.of(
            allowed + "GET http://c-split.example:9999", "9/ HTTP/1.1\r\nHost: c-split.example:99999\r\n\r\n" + unreadableLater
        ), "c-split", neither),
        Arguments.of("an unknown expectation before an unreadable head", List.of(
            "GET http://c-expect.example/ HTTP/1.1\r\nHost: c-expect.example\r\nExpect: 100-nope\r\n\r\n" + unreadableLater
        ), "c-expect", neither),
        Arguments.of("an unknown expectation after an allowed request", List.of(
            allowed, "GET http://c-expect.example/ HTTP/1.1\r\nHost: c-expect.example\r\nExpect: 100-nope\r\n\r\n" + unreadableLater
        ), "c-expect", neither),
        Arguments.of("an HTTP/2 preface before an unreadable head", List.of(preface + unreadableLater), "PRI", neither),
        Arguments.of("an HTTP/2 preface after an allowed request", List.of(allowed, preface + unreadableLater), "PRI", neither),
        Arguments.of("a bad port after an allowed h2c upgrade request", List.of(
            "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n" + h2c,
            "GET http://c-bad.example:99999/ HTTP/1.1\r\nHost: c-bad.example:99999\r\n\r\n" + unreadableLater
        ), "c-bad", neither),
        Arguments.of("a head the client ends inside after an allowed request", List.of(
            allowed, "GET http://c-partial.example:99999/ HTTP/1.1\r\nHost: c-partial.ex", PacedClient.HALF_CLOSE
        ), "c-partial", List.of("allowed")),
        Arguments.of("a head the client ends inside", List.of(
            "GET http://c-partial.example:99999/ HTTP/1.1\r\nHost: c-partial.ex", PacedClient.HALF_CLOSE
        ), "c-partial", List.of()),
        Arguments.of("a field too long after an allowed request", List.of(
            allowed, "GET http://c-long.example/ HTTP/1.1\r\nHost: c-long.example\r\nX-Big: " + "x".repeat(OVERSIZED) + "\r\n\r\n" + unreadableLater
        ), "c-long", neither),
        Arguments.of("a target too long before an unreadable head", List.of(
            "GET http://c-long.example/" + "p".repeat(OVERSIZED) + " HTTP/1.1\r\nHost: c-long.example\r\n\r\n" + unreadableLater
        ), "c-long", neither),
        Arguments.of("an HTTP/1.0 asterisk with no field after an allowed upload", List.of(
            "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 5\r\n\r\nhello", "GET * HTTP/1.0\r\n\r\n" + unreadableLater
        ), "*", neither),
        Arguments.of("an HTTP/1.0 dot segment with no field after fifty pipelined requests", List.of(
            allowed.repeat(50) + "GET http://c-dots.example/a/%2e%2e/b HTTP/1.0\r\n\r\n" + unreadableLater
        ), "c-dots", neither),
        Arguments.of("a Host naming another host before a bad port", List.of(
            "GET http://a-first.example/ HTTP/1.1\r\nHost: other.example\r\n\r\n"
                + "GET http://c-second.example:99999/ HTTP/1.1\r\nHost: c-second.example:99999\r\n\r\n" + unreadableLater
        ), "a-first", List.of("xff")),
        Arguments.of("a folded field before an unreadable head", List.of(
            "GET http://c-fold.example/ HTTP/1.1\r\nHost: c-fold.example\r\nX-A: a\r\n b\r\n\r\n" + unreadableLater
        ), "c-fold", List.of("xff")),
        Arguments.of("a bad port ending its lines with a bare line feed", List.of(
            "GET http://c-lf.example:99999/ HTTP/1.1\nHost: c-lf.example:99999\n\n" + unreadableLater
        ), "c-lf", List.of("xff")),
        Arguments.of("a method that is no UTF-8 after an allowed request", List.of(
            allowed, "G{e9}T http://c-method.example/ HTTP/1.1\r\nHost: c-method.example\r\n\r\n" + unreadableLater
        ), "c-method", neither),
        Arguments.of("control characters for a request line after an allowed request", List.of(
            allowed, "{1}{2}\r\n\r\n" + unreadableLater
        ), "<no target>", neither),
        Arguments.of("an HTTP/0.9 request line after an allowed request", List.of(
            allowed, "GET /c-nine\r\n\r\n" + unreadableLater
        ), "c-nine", neither),
        Arguments.of("an unknown version after an allowed request", List.of(
            allowed, "GET http://c-ver.example/ HTTP/9.9\r\nHost: c-ver.example\r\n\r\n" + unreadableLater
        ), "c-ver", neither),
        Arguments.of("an origin form with no Host after an allowed request", List.of(
            allowed, "GET /c-nohost HTTP/1.1\r\n\r\n" + unreadableLater
        ), "c-nohost", neither),
        Arguments.of("an origin form with a blank Host after an allowed request", List.of(
            allowed, "GET /c-blank HTTP/1.1\r\nHost: \r\n\r\n" + unreadableLater
        ), "c-blank", neither)
    );
  }

  static Stream<Arguments> headsNearJettysHeaderLimitBeforeaRefusedOne() {
    String ok = "GET http://a-ok.example/ HTTP/1.1\r\nHost: a-ok.example\r\n\r\n";
    String later = "GET http://z-later.example/ HTTP/1.1\r\nHost: z-later.example\r\n\r\n";
    String badPort = "GET http://c-ref.example:99999/ HTTP/1.1\r\nHost: c-ref.example:99999\r\n\r\n";
    Stream<Arguments> padded = IntStream.rangeClosed(0, 24)
        .map(step -> 8060 + 4 * step)
        .mapToObj(pad -> Arguments.of(
            "a field of " + pad + " bytes before a refused head", List.of(
                ok, "GET http://b-mid.example/ HTTP/1.1\r\nHost: b-mid.example\r\nX-Pad: " + "x".repeat(pad) + "\r\n\r\n" + badPort + later
            ), Map.of("431", "b-mid", "414", "b-mid", "400", "c-ref"), List.of("a-ok", "z-later")
        ));
    String allowed = "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
    String start = "GET http://c-pad.example/ HTTP/1.1\r\nHost: c-pad.example\r\nX-Pad: ";
    Stream<Arguments> sized = IntStream.iterate(8180, size -> size <= 8200, size -> size + 2)
        .mapToObj(size -> Arguments.of(
            "a head of " + size + " bytes before a bad port", List.of(
                allowed, start + "p".repeat(size - start.length() - 4) + "\r\n\r\n"
                    + "GET http://c-after.example:99999/ HTTP/1.1\r\nHost: c-after.example:99999\r\n\r\n"
            ), Map.of("431", "c-pad", "414", "c-pad", "400", "c-after"), List.of("allowed")
        ));
    return Stream.concat(padded, sized);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersJettysOwn414WithBodyNamingOnlyTheStatus(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.denyAll("nothing leaves")),
            socketDirectory
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://denied.example/probe-414" + "b".repeat(OVERSIZED) + " HTTP/1.1\r\nHost: denied.example\r\n"
              + "Connection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.URI_TOO_LONG_414);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("414 URI Too Long\n");
    assertThat(response)
        .doesNotContain("probe-414");
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .containsExactly(
            "HTTP GET http://denied.example/probe-414" + "b".repeat(DiagnosticsTarget.MAXIMUM_LENGTH - 34) + "... refused=414 URI Too Long"
        );
  }

  @Test
  void theUnixSocketShapeListensOnNoTcpPortWhereTheLoopbackShapeDoes(@TempDir Path socketDirectory) throws Exception {
    Set<String> before = listeningTcpSockets();
    Set<String> whileUnixSocketShaped;
    try (
        SandboxProxyServer proxy = ProxyConnector.UNIX_DOMAIN.start(
            socketDirectory, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), diagnostics::add,
            new SandboxSocketAddressResolver()
        )
    ) {
      whileUnixSocketShaped = listeningTcpSockets();
      assertThatThrownBy(proxy::port)
          .isInstanceOf(IllegalStateException.class);
    }
    Set<String> whileLoopbackShaped;
    int loopbackPort;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), diagnostics::add,
            new SandboxSocketAddressResolver()
        )
    ) {
      whileLoopbackShaped = listeningTcpSockets();
      loopbackPort = proxy.port();
    }

    assertThat(whileUnixSocketShaped)
        .isEqualTo(before);
    assertThat(whileLoopbackShaped)
        .anyMatch(socket -> socket.endsWith(":" + loopbackPort));
    assertThat(diagnostics)
        .contains("proxy started unixDomainSocket=" + socketDirectory.resolve(ProxyConnector.PROXY_SOCKET));
  }

  @ParameterizedTest
  @MethodSource("targetsTheClientCannotCarry")
  void answersTargetItsClientCannotCarryWith400BeforeAnyDecision(
      ProxyConnector connector,
      String request,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("*", "every host")),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, request);
    }

    assertThat(response)
        .startsWith("HTTP/1.1 400 ");
    assertThat(diagnostics)
        .noneMatch(line -> line.endsWith("decision=ALLOW"));
    assertThat(connected)
        .isEmpty();
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersWith502WhenForwardingFailsAfterTheDecision(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("upstream.example", "the one allowed host")),
            Optional.empty(),
            diagnostics::add,
            (host, port, context, promise) -> {
              throw new IllegalStateException("the resolver fails outside its promise");
            }
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(response)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .contains("HTTP GET http://upstream.example/v1 decision=ALLOW");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersWith502WhenAnythingThrowsInsideTheStepAfterTheDecision(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("upstream.example", "the one allowed host")),
            Optional.empty(),
            line -> {
              diagnostics.add(line);
              if (line.endsWith("decision=ALLOW")) {
                throw new IllegalStateException("the step after the decision fails");
              }
            },
            recordingAndFailing(new CopyOnWriteArrayList<>())
        )
    ) {
      response = connector.exchange(
          proxy,
          socketDirectory,
          "GET http://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(response)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .contains("HTTP GET http://upstream.example/v1 decision=ALLOW");
  }

  @ParameterizedTest
  @CsvSource({
      "TCP, Content-Length: 5, hello",
      "TCP, Transfer-Encoding: chunked, 5~hello~0~~",
      "UNIX_DOMAIN, Content-Length: 5, hello",
      "UNIX_DOMAIN, Transfer-Encoding: chunked, 5~hello~0~~"
  })
  void forwardsExpectContinueBodyWithoutAddingContentType(
      ProxyConnector connector,
      String framing,
      String body,
      @TempDir Path socketDirectory
  ) throws Exception {
    HttpTester.Response response;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            EVERY_HOST_ON_LOOPBACK
        )
    ) {
      response = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "POST http://upstream.example:" + upstream.port() + "/v1 HTTP/1.1\r\nHost: upstream.example:" + upstream.port()
              + "\r\nExpect: 100-continue\r\n" + framing + "\r\nConnection: close\r\n\r\n" + body.replace("~", "\r\n")
      ));
      assertThat(upstream.bodies())
          .containsExactly("hello");
      assertThat(upstream.headers())
          .singleElement()
          .satisfies(headers -> assertThat(headers.stream()
              .map(HttpField::getLowerCaseName))
              .containsExactlyInAnyOrder("host", "expect", framing.substring(0, framing.indexOf(':'))
                  .toLowerCase(Locale.ROOT)));
    }

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersTunnelWhoseResolutionTimesOutWith504AsTheForwardPathDoes(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    HttpTester.Response forward;
    HttpTester.Response tunnel;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "times out upstream")),
            socketDirectory,
            (host, port, context, promise) -> promise.failed(new TimeoutException("upstream too slow"))
        )
    ) {
      forward = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "GET http://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
      ));
      tunnel = HttpTester.parseResponse(connector.exchange(
          proxy,
          socketDirectory,
          "CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n"
      ));
    }

    assertThat(forward.getStatus())
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    assertThat(tunnel.getStatus())
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
  }

  @ParameterizedTest
  @CsvSource({
      "denied.example, denied.example.",
      "denied.example, DENIED.EXAMPLE.",
      "93.184.215.14, [::ffff:93.184.215.14]",
      "bücher.example, xn--bcher-kva.example",
      "xn--bcher-kva.example, XN--BCHER-KVA.example.",
      "93.184.215.14, 1572394766",
      "2001:db8::bad, [2001:db8::bad]",
      "[2001:db8::bad], [2001:db8:0:0:0:0:0:bad]",
      "[2001:db8::bad], [2001:db8::0:bad]"
  })
  void appliesHostDenyToEverySpellingOfThatHost(String deniedPattern, String spelling, @TempDir Path socketDirectory)
      throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(
                new NetworkRule(deniedPattern, Optional.empty(), Decision.DENY, "the one denied host"),
                NetworkRule.allowHost("*", "every other host")
            ),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        )
    ) {
      forward = ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://" + spelling + "/v1 HTTP/1.1\r\nHost: " + spelling + "\r\nConnection: close\r\n\r\n"
      );
      tunnel = ProxyConnector.TCP.exchange(
          proxy,
          socketDirectory,
          "CONNECT " + spelling + ":443 HTTP/1.1\r\nHost: " + spelling + ":443\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://elsewhere.example/v1 HTTP/1.1\r\nHost: elsewhere.example\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy,
          socketDirectory,
          "CONNECT elsewhere.example:443 HTTP/1.1\r\nHost: elsewhere.example:443\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 403 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 403 ");
    assertThat(connected)
        .containsExactly("elsewhere.example:80", "elsewhere.example:443");
  }

  @Test
  void resolvesTheCanonicalSpellingTheDecisionWasMadeOn(@TempDir Path socketDirectory) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("allowed.example", "the one allowed host")),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://ALLOWED.Example./v1 HTTP/1.1\r\nHost: ALLOWED.Example.\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy,
          socketDirectory,
          "CONNECT ALLOWED.Example.:443 HTTP/1.1\r\nHost: ALLOWED.Example.:443\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(connected)
        .containsExactly("allowed.example:80", "allowed.example:443");
  }

  @ParameterizedTest
  @MethodSource("tunnelsNodesFetchOpens")
  void tunnelsTheConnectNodesFetchSendsWithItsDefaultPortLeftOutOfHost(
      ProxyConnector connector,
      String target,
      String hostHeader,
      @TempDir Path socketDirectory
  ) throws Exception {
    HttpTester.Response tunnelled;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("*", "every host")),
            socketDirectory,
            everyHostOn(upstream.port())
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(
          "CONNECT " + target + " HTTP/1.1\r\nhost: " + hostHeader + "\r\nconnection: close\r\n"
              + "proxy-connection: keep-alive\r\n\r\n"
      );
      String established = conversation.readHead();
      assertThat(established)
          .isEqualTo("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
      conversation.send("GET /through-the-tunnel HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n");
      tunnelled = HttpTester.parseResponse(conversation.readToEnd());
    }

    assertThat(tunnelled.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(diagnostics)
        .contains("CONNECT " + target + " decision=ALLOW");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void tunnelsTheConnectPythonsClientsSendWithTheBracketsLeftOutOfHost(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String target = "[2001:db8::8]:9871";
    HttpTester.Response tunnelled;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("*", "every host")),
            socketDirectory,
            everyHostOn(upstream.port())
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send("CONNECT [2001:db8::8]:9871 HTTP/1.1\r\nHost: 2001:db8::8:9871\r\n\r\n");
      assertThat(conversation.readHead())
          .isEqualTo("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
      conversation.send("GET /through-the-tunnel HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n");
      tunnelled = HttpTester.parseResponse(conversation.readToEnd());
    }

    assertThat(tunnelled.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(diagnostics)
        .contains("CONNECT " + target + " decision=ALLOW");
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"[2001:db8::]:81", "[::]:81", "[::ffff:1.2.3.4]:81"})
  void leavesToJettyaHostThatIsNoAddressOnceItsBracketsAreGone(String target, @TempDir Path socketDirectory) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    String hostField = target.replace("[", "")
        .replace("]", "");
    String answer;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(looked)
        )
    ) {
      answer = ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "CONNECT " + target + " HTTP/1.1\r\nHost: " + hostField + "\r\n\r\n"
      );
    }

    assertThat(answer)
        .startsWith("HTTP/1.1 400 ");
    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .contains("CONNECT " + target + " refused=400 Bad IPv6 host");
  }

  @Test
  void readsaLowerCaseConnectAsAnOrdinaryMethodAndTheNextHeadAsaHead() throws Exception {
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            null, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(new CopyOnWriteArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, null, "connect http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"
              + "GET http://b.example/ HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(diagnostics)
        .contains("HTTP GET http://b.example/ decision=ALLOW");
  }

  @Test
  void namesNoTargetForaHeadThatNamesNothingButaQuery() throws Exception {
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            null, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(new CopyOnWriteArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, null, "GET ?x HTTP/1.0\r\n\r\n");
    }

    assertThat(diagnostics)
        .anyMatch(line -> line.startsWith("HTTP GET <no target> refused="));
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "an absolute target with no Host | GET http://a.example:99999/x HTTP/1.0\\r\\n\\r\\n | HTTP GET http://a.example:99999/x | Bad port",
      "an absolute target one past the range | GET http://a.example:65536/x HTTP/1.0\\r\\n\\r\\n | HTTP GET http://a.example:65536/x | Bad port",
      "an absolute target at port zero | GET http://a.example:0/x HTTP/1.0\\r\\n\\r\\n | HTTP GET http://a.example:0/x | Bad port",
      "an absolute target whose port does not parse | GET http://a.example:1a/x HTTP/1.0\\r\\n\\r\\n | HTTP GET http://a.example:1a/x | Bad authority",
      "an absolute target and its Host | GET http://a.example:99999/x HTTP/1.1\\r\\nHost: a.example:99999\\r\\n\\r\\n"
          + " | HTTP GET http://a.example:99999/x | Bad port",
      "a Host field | GET /x HTTP/1.1\\r\\nHost: a.example:99999\\r\\n\\r\\n | HTTP GET /x | Bad port",
      "a Host field at port zero | GET /x HTTP/1.1\\r\\nHost: a.example:0\\r\\n\\r\\n | HTTP GET /x | Bad port",
      "a Host field whose port does not parse | GET /x HTTP/1.1\\r\\nHost: a.example:1a\\r\\n\\r\\n | HTTP GET /x | Bad Port",
      "a CONNECT authority | CONNECT a.example:99999 HTTP/1.1\\r\\nHost: a.example:99999\\r\\n\\r\\n | CONNECT a.example:99999 | Bad port",
      "a CONNECT authority one past the range | CONNECT a.example:65536 HTTP/1.1\\r\\nHost: a.example:65536\\r\\n\\r\\n"
          + " | CONNECT a.example:65536 | Bad port",
      "a CONNECT authority at port zero | CONNECT a.example:0 HTTP/1.1\\r\\nHost: a.example:0\\r\\n\\r\\n | CONNECT a.example:0 | Bad port",
      "a CONNECT authority whose port does not parse | CONNECT a.example:1a HTTP/1.1\\r\\nHost: a.example:1a\\r\\n\\r\\n"
          + " | CONNECT a.example:1a | Bad Port"
  })
  void refusesaPortOutsideTheRangeAsaMalformedRequestBeforeAnyDecisionOrLookupWithFixedWords(
      String name,
      String request,
      String subject,
      String words,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(looked)
        )
    ) {
      response = ProxyConnector.TCP.exchange(proxy, socketDirectory, request.replace("\\r\\n", "\r\n"));
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly(subject + " refused=400 " + words);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void namesaPortTooLargeForAnIntAsTheClientWroteItWhenNoHostComesBeforeIt(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(looked)
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, "GET http://:4294967377/x HTTP/1.0\r\n\r\n");
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly("HTTP GET http://:4294967377/x refused=400 Bad port");
  }

  @ParameterizedTest(name = "{0} {3}")
  @MethodSource("portsTheClientWroteOutsideTheRange")
  void refusesaPortTheClientWroteOutsideTheRangeOrLongerThanaPortBeforeAnyDecisionOrLookup(
      String request,
      String subject,
      String words,
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(looked)
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, request.replace("\\r\\n", "\r\n"));
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly(subject + " refused=400 " + words);
  }

  static Stream<Arguments> portsTheClientWroteOutsideTheRange() {
    return Stream.of(
            Arguments.of("GET http://a.example:4294967296/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:4294967296/x", "Bad port"),
            Arguments.of("GET http://a.example:4294967377/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:4294967377/x", "Bad port"),
            Arguments.of("GET http://a.example:4294967376/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:4294967376/x", "Bad port"),
            Arguments.of("GET http://a.example:2147483648/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:2147483648/x", "Bad port"),
            Arguments.of("GET http://a.example:4294967295/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:4294967295/x", "Bad port"),
            Arguments.of(
                "GET http://a.example:18446744073709551697/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:18446744073709551697/x",
                "Bad port"
            ),
            Arguments.of("GET http://a.example:4294967377 HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:4294967377", "Bad port"),
            Arguments.of("GET http://a.example:065535/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:065535/x", "Bad port"),
            Arguments.of("GET http://a.example:/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:/x", "Bad port"),
            Arguments.of("GET /x HTTP/1.1\\r\\nHost: a.example:\\r\\n\\r\\n", "HTTP GET /x", "Blank port"),
            Arguments.of("CONNECT a.example: HTTP/1.1\\r\\nHost: a.example:\\r\\n\\r\\n", "CONNECT a.example:", "Blank port"),
            Arguments.of("GET http://a.example:+81/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://a.example:+81/x", "Bad authority"),
            Arguments.of("GET http://[::1]:4294967377/x HTTP/1.0\\r\\n\\r\\n", "HTTP GET http://[::1]:4294967377/x", "Bad port"),
            Arguments.of(
                "GET http://a.example:4294967376/x HTTP/1.1\\r\\nHost: a.example\\r\\nConnection: close\\r\\n\\r\\n",
                "HTTP GET http://a.example:4294967376/x", "Bad port"
            ),
            Arguments.of("GET /x HTTP/1.1\\r\\nHost: a.example:+9871\\r\\nConnection: close\\r\\n\\r\\n", "HTTP GET /x", "Bad port"),
            Arguments.of("GET /x HTTP/1.1\\r\\nHost: a.example:065535\\r\\nConnection: close\\r\\n\\r\\n", "HTTP GET /x", "Bad port"),
            Arguments.of(
                "GET http://a.example:9871/x HTTP/1.1\\r\\nHost: a.example:+9871\\r\\nConnection: close\\r\\n\\r\\n",
                "HTTP GET http://a.example:9871/x", "Bad port"
            ),
            Arguments.of("CONNECT a.example:+443 HTTP/1.1\\r\\nHost: a.example:+443\\r\\n\\r\\n", "CONNECT a.example:+443", "Bad port"),
            Arguments.of(
                "CONNECT a.example:000443 HTTP/1.1\\r\\nHost: a.example:000443\\r\\n\\r\\n", "CONNECT a.example:000443", "Bad port"
            ),
            Arguments.of("CONNECT a.example:443 HTTP/1.1\\r\\nHost: a.example:+443\\r\\n\\r\\n", "CONNECT a.example:443", "Bad port"),
            Arguments.of("CONNECT a:+443 HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n", "CONNECT a:+443", "Bad port"),
            Arguments.of(
                "GET http://a.example:65536/x HTTP/1.1\\r\\nHost: a.example\\r\\nConnection: close\\r\\n\\r\\n",
                "HTTP GET http://a.example:65536/x", "the Host header names another host than the request target"
            )
        )
        .flatMap(row -> Stream.of(ProxyConnector.values())
            .map(connector -> Arguments.of(row.get()[0], row.get()[1], row.get()[2], connector)));
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "GET http://a.example:00080/x HTTP/1.0\\r\\n\\r\\n | a.example:80",
      "GET http://a.example:09871/x HTTP/1.0\\r\\n\\r\\n | a.example:9871",
      "GET /x HTTP/1.1\\r\\nHost: a.example:09871\\r\\nConnection: close\\r\\n\\r\\n | a.example:9871",
      "GET /x:99999 HTTP/1.1\\r\\nHost: a.example\\r\\nConnection: close\\r\\n\\r\\n | a.example:80",
      "GET http://a.example?x:99999 HTTP/1.0\\r\\n\\r\\n | a.example:80",
      "GET http://a.example#x:99999 HTTP/1.0\\r\\n\\r\\n | a.example:80",
      "GET http://[2001:db8::1]:81/x HTTP/1.0\\r\\n\\r\\n | [2001:db8:0:0:0:0:0:1]:81"
  })
  void decidesaPortOfAtMostFiveDigitsTheClientWroteOnTheNumberTheyName(String request, String looked, @TempDir Path socketDirectory)
      throws Exception {
    List<String> lookups = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(lookups)
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, socketDirectory, request.replace("\\r\\n", "\r\n"));
    }

    assertThat(lookups)
        .containsExactly(looked);
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "GET http://a.example:99999/x?key=secret HTTP/1.0\\r\\n\\r\\n | HTTP GET http://a.example:99999/x refused=400 Bad port",
      "GET http://a.example:4294967377?key=secret HTTP/1.0\\r\\n\\r\\n | HTTP GET http://a.example:4294967377 refused=400 Bad port",
      "GET http://a.example:99999/x#f?key=secret HTTP/1.0\\r\\n\\r\\n | HTTP GET http://a.example:99999/x refused=400 Fragment",
      "GET http://{ff}bad.example/x?key=secret HTTP/1.1\\r\\nHost: {ff}bad.example\\r\\n\\r\\n"
          + " | HTTP GET http://\\xffbad.example/x refused=400 the request target is no valid UTF-8"
  })
  void leavesTheQueryStringOutOfaHeadTheRawLayerNames(String request, String line, @TempDir Path socketDirectory) throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, spelled(request.replace("\\r\\n", "\r\n"))
              .getBytes(StandardCharsets.ISO_8859_1)
      );
    }

    assertThat(diagnostics)
        .filteredOn(each -> !each.startsWith("proxy "))
        .containsExactly(line)
        .noneMatch(each -> each.contains("secret"));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("targetsNamingTheAddressItsClientsReachItAt")
  void refusesaTargetNamingTheAddressItsClientsReachItAtBeforeAnyDecisionOnEitherConnector(
      String target,
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    String named;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(looked)
        )
    ) {
      InetSocketAddress reached = connector == ProxyConnector.TCP
          ? new InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.port()) : BwrapNetworkBridgeScript.egressAddress();
      named = target.replace("{host}", reached.getAddress()
              .getHostAddress())
          .replace("{port}", String.valueOf(reached.getPort()));
      connector.exchange(
          proxy, socketDirectory, "GET http://" + named + "/x HTTP/1.1\r\nHost: " + named + "\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly("HTTP GET http://" + named + "/x refused=403 the target is the sandbox proxy itself");
  }

  @ParameterizedTest
  @MethodSource("targetsNamingTheAddressItsClientsReachItAt")
  void refusesaTunnelNamingTheAddressItsClientsReachItAtBeforeAnyDecisionOnEitherConnector(
      String target,
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    String named;
    String response;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(looked)
        )
    ) {
      InetSocketAddress reached = connector == ProxyConnector.TCP
          ? new InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.port()) : BwrapNetworkBridgeScript.egressAddress();
      named = target.replace("{host}", reached.getAddress()
              .getHostAddress())
          .replace("{port}", String.valueOf(reached.getPort()));
      response = connector.exchange(
          proxy, socketDirectory, "CONNECT " + named + " HTTP/1.1\r\nHost: " + named + "\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly("CONNECT " + named + " refused=403 the target is the sandbox proxy itself");
  }

  static Stream<Arguments> targetsNamingTheAddressItsClientsReachItAt() {
    return Stream.of(
        Arguments.of("{host}:{port}", ProxyConnector.TCP),
        Arguments.of("{host}:9", ProxyConnector.TCP),
        Arguments.of("a.example:{port}", ProxyConnector.TCP),
        Arguments.of("{host}:{port}", ProxyConnector.UNIX_DOMAIN),
        Arguments.of("0.0.0.0:{port}", ProxyConnector.TCP),
        Arguments.of("0.0.0.0:{port}", ProxyConnector.UNIX_DOMAIN)
    );
  }

  @Test
  void connectsAnAllowedTargetOnTheBridgesPortOverTheUnixSocketOnBothPaths(@TempDir Path socketDirectory) throws Exception {
    String target = "host.example:" + BwrapNetworkBridgeScript.egressAddress()
        .getPort();
    String forward;
    HttpTester.Response tunnelled;
    List<String> reached;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.UNIX_DOMAIN,
            List.of(NetworkRule.allowHost("host.example", "the target")),
            socketDirectory,
            everyHostOn(upstream.port())
        );
        ProxyConversation conversation = ProxyConnector.UNIX_DOMAIN.open(proxy, socketDirectory)
    ) {
      forward = ProxyConnector.UNIX_DOMAIN.exchange(
          proxy, socketDirectory, "GET http://" + target + "/forward HTTP/1.1\r\nHost: " + target + "\r\nConnection: close\r\n\r\n"
      );
      conversation.send("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
      assertThat(conversation.readHead())
          .startsWith("HTTP/1.1 200 ");
      conversation.send("GET /tunnel HTTP/1.1\r\nHost: " + target + "\r\nConnection: close\r\n\r\n");
      tunnelled = HttpTester.parseResponse(conversation.readToEnd());
      reached = upstream.requestLines();
    }

    assertThat(HttpTester.parseResponse(forward)
        .getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(tunnelled.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(reached)
        .anyMatch(line -> line.contains("/forward"))
        .anyMatch(line -> line.contains("/tunnel"));
    assertThat(diagnostics)
        .contains("HTTP GET http://" + target + "/forward decision=ALLOW", "CONNECT " + target + " decision=ALLOW")
        .noneMatch(line -> line.contains("proxy itself"));
  }

  @ParameterizedTest
  @MethodSource("loopbackTargetsThatAreNotTheBridge")
  void refusesaLoopbackTargetThatIsNotTheBridgeAfterItsDecisionOverTheUnixSocketOnBothPaths(
      String target,
      @TempDir Path socketDirectory
  ) throws Exception {
    InetAddress loopback = BwrapNetworkBridgeScript.egressAddress()
        .getAddress();
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.UNIX_DOMAIN,
            List.of(NetworkRule.allowHost("*", "every host")),
            socketDirectory,
            new SandboxSocketAddressResolver(host -> new InetAddress[] {loopback})
        )
    ) {
      forward = ProxyConnector.UNIX_DOMAIN.exchange(
          proxy, socketDirectory, "GET http://" + target + "/x HTTP/1.1\r\nHost: " + target + "\r\nConnection: close\r\n\r\n"
      );
      awaitTrue(() -> diagnostics.contains("HTTP GET http://" + target + "/x refused=private-or-local-address "
          + loopback.getHostAddress()));
      tunnel = ProxyConnector.UNIX_DOMAIN.exchange(
          proxy, socketDirectory, "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 502 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly(
            "HTTP GET http://" + target + "/x decision=ALLOW",
            "HTTP GET http://" + target + "/x refused=private-or-local-address " + loopback.getHostAddress(),
            "CONNECT " + target + " decision=ALLOW",
            "CONNECT " + target + " refused=private-or-local-address " + loopback.getHostAddress()
        );
  }

  @Test
  void decidesTheUnspecifiedAddressOnaPortThatIsNotTheBridgesOverTheUnixSocketOnBothPaths(@TempDir Path socketDirectory) throws Exception {
    String target = "0.0.0.0:9";
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.UNIX_DOMAIN, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory,
            new SandboxSocketAddressResolver()
        )
    ) {
      forward = ProxyConnector.UNIX_DOMAIN.exchange(
          proxy, socketDirectory, "GET http://" + target + "/x HTTP/1.1\r\nHost: " + target + "\r\nConnection: close\r\n\r\n"
      );
      awaitTrue(() -> diagnostics.contains("HTTP GET http://" + target + "/x refused=private-or-local-address 0.0.0.0"));
      tunnel = ProxyConnector.UNIX_DOMAIN.exchange(
          proxy, socketDirectory, "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 502 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly(
            "HTTP GET http://" + target + "/x decision=ALLOW",
            "HTTP GET http://" + target + "/x refused=private-or-local-address 0.0.0.0",
            "CONNECT " + target + " decision=ALLOW",
            "CONNECT " + target + " refused=private-or-local-address 0.0.0.0"
        );
  }

  static Stream<String> loopbackTargetsThatAreNotTheBridge() {
    int port = BwrapNetworkBridgeScript.egressAddress()
        .getPort();
    return Stream.of("rebound.example:" + port, "localhost:" + port, "127.0.0.1:9");
  }

  @ParameterizedTest(name = "port {0}")
  @ValueSource(ints = {1, 65_535})
  void decidesaTargetAtEitherEndOfThePortRange(int port, @TempDir Path socketDirectory) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            recordingAndFailing(looked)
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, socketDirectory, "GET http://a.example:" + port + "/x HTTP/1.0\r\n\r\n");
    }

    assertThat(looked)
        .isNotEmpty();
    assertThat(diagnostics)
        .contains("HTTP GET http://a.example:" + port + "/x decision=ALLOW");
  }

  @ParameterizedTest
  @MethodSource("authoritiesTheHostHeaderDisagreesWith")
  void answersEveryOtherHostHeaderDisagreeingWithTheTargetWith400BeforeAnyDecision(
      ProxyConnector connector,
      String request,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("*", "every host")),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, request);
    }

    assertThat(HttpTester.parseResponse(response)
        .getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(HttpTester.parseResponse(response)
        .getContent())
        .isEqualTo("400 Bad Request\n");
    assertThat(diagnostics)
        .noneMatch(line -> line.contains("decision="))
        .anyMatch(line -> line.contains(" refused=400 the Host header names another host than the request target"));
    assertThat(connected)
        .isEmpty();
  }

  @Test
  void relaxesNoCompliancePointOfJettysButTheAuthorityCheckWardenMakesItself() {
    Set<HttpCompliance.Violation> expected = EnumSet.copyOf(HttpCompliance.RFC9110.getAllowed());
    expected.add(HttpCompliance.Violation.MISMATCHED_AUTHORITY);

    HttpConfiguration configuration = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration();
    HttpConfiguration defaults = new HttpConfiguration();

    assertThat(configuration.getHttpCompliance()
        .getAllowed())
        .isEqualTo(expected);
    assertThat(configuration.getUriCompliance())
        .isEqualTo(defaults.getUriCompliance());
  }

  @ParameterizedTest
  @MethodSource("spellingsThatNameNoHost")
  void answersSpellingThatNamesNoHostWith400BeforeAnyDecisionOrResolution(
      ProxyConnector connector,
      String denied,
      String spelling,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> resolved = new CopyOnWriteArrayList<>();
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(
                new NetworkRule(denied, Optional.empty(), Decision.DENY, "the one denied host"),
                NetworkRule.allowHost("*", "every other host")
            ),
            Optional.empty(),
            diagnostics::add,
            productionResolutionThenNoConnection(resolved)
        )
    ) {
      forward = connector.exchange(
          proxy, socketDirectory, "GET http://" + spelling + "/v1 HTTP/1.1\r\nHost: " + spelling + "\r\nConnection: close\r\n\r\n"
      );
      tunnel = connector.exchange(
          proxy,
          socketDirectory,
          "CONNECT " + spelling + ":443 HTTP/1.1\r\nHost: " + spelling + ":443\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 400 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 400 ");
    assertThat(diagnostics)
        .noneMatch(line -> line.contains("decision="))
        .filteredOn(line -> line.contains(" refused="))
        .hasSize(2);
    assertThat(resolved)
        .isEmpty();
  }

  @Test
  void decidesAndResolvesTheSpellingOfOneHostItReadOnce(@TempDir Path socketDirectory) throws Exception {
    List<String> resolved = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(
                new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "the one denied host"),
                NetworkRule.allowHost("*", "every other host")
            ),
            Optional.empty(),
            diagnostics::add,
            productionResolutionThenNoConnection(resolved)
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://DENIED.example./v1 HTTP/1.1\r\nHost: DENIED.example.\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://3221225985/v1 HTTP/1.1\r\nHost: 3221225985\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy,
          socketDirectory,
          "CONNECT 3221225985:443 HTTP/1.1\r\nHost: 3221225985:443\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(diagnostics)
        .contains("HTTP GET http://DENIED.example./v1 decision=DENY");
    assertThat(resolved)
        .containsExactly("192.0.2.1:80", "192.0.2.1:443");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void forwardsHttp10RequestAsHttp11WithTheHostOfTheTargetItDecided(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> requestLines;
    List<HttpFields> headers;
    int upstreamPort;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            everyHostOn(upstream.port())
        )
    ) {
      upstreamPort = upstream.port();
      connector.exchange(
          proxy, socketDirectory, "GET http://UPSTREAM.example.:" + upstreamPort + "/a?b=1 HTTP/1.0\r\nX-Client: own\r\n\r\n"
      );
      requestLines = upstream.requestLines();
      headers = upstream.headers();
    }

    assertThat(requestLines)
        .containsExactly("GET /a?b=1 HTTP/1.1");
    assertThat(headers)
        .singleElement()
        .satisfies(fields -> assertThat(fields.stream()
            .map(field -> field.getLowerCaseName() + ": " + field.getValue())
            .toList())
            .containsExactlyInAnyOrder("x-client: own", "host: upstream.example:" + upstreamPort));
  }

  @ParameterizedTest
  @CsvSource({
      "*.1.2, foo.1.2, 400, bar.example",
      "*.127.1, foo.127.1, 400, bar.example",
      "*.bücher.example, a.xn--bcher-kva.example, 403, b.example"
  })
  void appliesSuffixDenyToNamesBelowItOnBothPathsWhateverItsLabelsLookLike(
      String deniedSuffix,
      String deniedHost,
      int forwardStatus,
      String allowedHost,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(
                new NetworkRule(deniedSuffix, Optional.empty(), Decision.DENY, "every name below the suffix"),
                NetworkRule.allowHost("*", "every other host")
            ),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        )
    ) {
      forward = ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://" + deniedHost + "/v1 HTTP/1.1\r\nHost: " + deniedHost + "\r\nConnection: close\r\n\r\n"
      );
      tunnel = ProxyConnector.TCP.exchange(
          proxy,
          socketDirectory,
          "CONNECT " + deniedHost + ":443 HTTP/1.1\r\nHost: " + deniedHost + ":443\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://" + allowedHost + "/v1 HTTP/1.1\r\nHost: " + allowedHost + "\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 " + forwardStatus + " ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 403 ");
    assertThat(diagnostics)
        .contains("CONNECT " + deniedHost + ":443 decision=DENY");
    assertThat(connected)
        .containsExactly(allowedHost + ":80");
  }

  @ParameterizedTest
  @CsvSource({"*.2, 93.184.215.2", "*.0.2, 1.0.0.2"})
  void leavesEveryAddressLiteralBelowaSuffixDenyToTheOtherRulesOnBothPaths(
      String deniedSuffix,
      String address,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(
                new NetworkRule(deniedSuffix, Optional.empty(), Decision.DENY, "every name below the suffix"),
                NetworkRule.allowHost("*", "every other host")
            ),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://" + address + "/v1 HTTP/1.1\r\nHost: " + address + "\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "CONNECT " + address + ":443 HTTP/1.1\r\nHost: " + address + ":443\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(diagnostics)
        .contains("HTTP GET http://" + address + "/v1 decision=ALLOW", "CONNECT " + address + ":443 decision=ALLOW");
    assertThat(connected)
        .containsExactlyInAnyOrder(address + ":80", address + ":443");
  }

  @ParameterizedTest
  @MethodSource("addressDeniesWhateverNameLeadsThere")
  void refusesConnectionToAnAddressAnAddressRuleDeniesWhateverNameResolvedToIt(
      ProxyConnector connector,
      List<NetworkRule> rules,
      @TempDir Path socketDirectory
  ) throws Exception {
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            rules,
            Optional.empty(),
            diagnostics::add,
            ReportedResolver.answeringOnThePortAsked(InetAddress.ofLiteral("192.0.2.1"))
        )
    ) {
      forward = connector.exchange(
          proxy, socketDirectory, "GET http://named.example/v1 HTTP/1.1\r\nHost: named.example\r\nConnection: close\r\n\r\n"
      );
      tunnel = connector.exchange(
          proxy, socketDirectory, "CONNECT named.example:443 HTTP/1.1\r\nHost: named.example:443\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 403 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 403 ");
    assertThat(diagnostics)
        .contains(
            "HTTP GET http://named.example/v1 decision=ALLOW",
            "HTTP GET http://named.example/v1 refused=address-rule 192.0.2.1",
            "CONNECT named.example:443 decision=ALLOW",
            "CONNECT named.example:443 refused=address-rule 192.0.2.1"
        );
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void leavesAnAddressAnAddressRuleDoesNotDenyToTheNameDecision(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String forward;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(
                new NetworkRule("192.0.2.1", Optional.empty(), Decision.DENY, "another address"),
                new NetworkRule("127.0.0.1", Optional.of(9), Decision.DENY, "this address on another port"),
                NetworkRule.allowHost("upstream.example", "the recording upstream")
            ),
            socketDirectory,
            everyHostOn(upstream.port())
        )
    ) {
      forward = connector.exchange(
          proxy, socketDirectory, "GET http://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 200 ");
  }

  @ParameterizedTest
  @MethodSource("addressesInAnotherSpellingOfaDeniedOne")
  void refusesaResolvedAddressInAnotherSpellingOfaDeniedAddress(
      ProxyConnector connector,
      String denied,
      String resolved,
      @TempDir Path socketDirectory
  ) throws Exception {
    assertAddressRuleRefusesBothPaths(
        connector,
        List.of(
            new NetworkRule(denied, Optional.empty(), Decision.DENY, "the denied address"),
            NetworkRule.allowHost("*", "every other host")
        ),
        resolved,
        socketDirectory
    );
  }

  @ParameterizedTest
  @MethodSource("addressesInAnotherSpellingOfaDeniedOne")
  void refusesaResolvedAddressaLaterExactDenyNamesOverAnEarlierAllowOfAnotherSpelling(
      ProxyConnector connector,
      String otherSpelling,
      String resolved,
      @TempDir Path socketDirectory
  ) throws Exception {
    assertAddressRuleRefusesBothPaths(
        connector,
        List.of(
            NetworkRule.allowHost(otherSpelling, "another spelling of the address"),
            new NetworkRule(resolved, Optional.empty(), Decision.DENY, "the exact address"),
            NetworkRule.allowHost("*", "every other host")
        ),
        resolved,
        socketDirectory
    );
  }

  @ParameterizedTest
  @MethodSource("addressRulesThatLeaveLoopbackToTheNameDecision")
  void leavesAnAddressToTheNameDecisionWhenAnEarlierExactRuleOrAnotherPortDecidesIt(
      ProxyConnector connector,
      List<NetworkRule> rules,
      @TempDir Path socketDirectory
  ) throws Exception {
    String forward;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(connector, rules, socketDirectory, everyHostOn(upstream.port()))
    ) {
      forward = connector.exchange(
          proxy, socketDirectory, "GET http://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 200 ");
  }

  @ParameterizedTest
  @MethodSource("asksAnsweredEitherWayWithOrWithoutAnAddressRule")
  void asksBeforeAnyLookupAndLooksNothingUpForaDeniedAsk(
      ProxyConnector connector,
      Decision answer,
      List<NetworkRule> rules,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            rules,
            Optional.of(request -> {
              events.add("ask " + request.host());
              return CompletableFuture.completedFuture(answer);
            }),
            diagnostics::add,
            (host, port, context, promise) -> {
              events.add("lookup " + host);
              promise.failed(new UnknownHostException(host));
            }
        )
    ) {
      connector.exchange(
          proxy, socketDirectory, "GET http://asked.example/v1 HTTP/1.1\r\nHost: asked.example\r\nConnection: close\r\n\r\n"
      );
      connector.exchange(proxy, socketDirectory, "CONNECT asked.example:443 HTTP/1.1\r\nHost: asked.example:443\r\n\r\n");
    }

    assertThat(events)
        .isEqualTo(answer == Decision.ALLOW
            ? List.of("ask asked.example", "lookup asked.example", "ask asked.example", "lookup asked.example")
            : List.of("ask asked.example", "ask asked.example"));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void looksAnAllowedNameUpOncePerRequestWhileAnAddressRuleIsInForce(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> lookups = new CopyOnWriteArrayList<>();
    String forward;
    String established;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(
                new NetworkRule("192.0.2.1", Optional.empty(), Decision.DENY, "an address rule in force"),
                NetworkRule.allowHost("upstream.example", "the recording upstream")
            ),
            socketDirectory,
            (host, port, context, promise) -> {
              lookups.add(host + ":" + port);
              promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), upstream.port())));
            }
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      forward = connector.exchange(
          proxy, socketDirectory, "GET http://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
      );
      conversation.send("CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n");
      established = conversation.readHead();
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 200 ");
    assertThat(established)
        .startsWith("HTTP/1.1 200 ");
    assertThat(lookups)
        .containsExactly("upstream.example:80", "upstream.example:443");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("connectTargetsWithNoReadablePort")
  void refusesaConnectTargetWithNoReadablePortWith400NamingTheTargetAsSent(
      String target,
      String words,
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> resolved = new CopyOnWriteArrayList<>();
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, recordingAndFailing(resolved)
        )
    ) {
      response = connector.exchange(
          proxy, socketDirectory, "CONNECT " + target + " HTTP/1.1\r\nUser-Agent: Wget/1.25.0\r\nHost: " + target + "\r\n\r\n"
      );
    }

    assertThat(response)
        .startsWith("HTTP/1.1 400 ");
    assertThat(resolved)
        .isEmpty();
    assertThat(diagnostics)
        .noneMatch(line -> line.contains("decision="))
        .contains("CONNECT " + target + " refused=unforwardable " + words);
  }

  static Stream<Arguments> connectTargetsWithNoReadablePort() {
    return Stream.of("64:ff9b::a01:203:9722", "fd00::5:9722", "2001:0:c633:6407::f5fe:fdfc:443", "2001:db8::8:9871", "allowed.example")
        .flatMap(target -> Stream.of(ProxyConnector.values())
            .map(connector -> Arguments.of(
                target, target.contains(":") ? "the target names an IPv6 address without brackets" : "the target names no port", connector
            )));
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "OPTIONS * HTTP/1.1\\r\\nHost: a.example:9871\\r\\nConnection: close\\r\\n\\r\\n | HTTP OPTIONS *",
      "OPTIONS * HTTP/1.1\\r\\nHost: a.example\\r\\nConnection: close\\r\\n\\r\\n | HTTP OPTIONS *",
      "OPTIONS * HTTP/1.0\\r\\n\\r\\n | HTTP OPTIONS *",
      "OPTIONS * HTTP/1.1\\r\\nHost: {own}\\r\\nConnection: close\\r\\n\\r\\n | HTTP OPTIONS *",
      "CONNECT a.example:443 HTTP/1.1\\r\\nHost: a.example:443\\r\\n\\r\\n | CONNECT a.example:443",
      "CONNECT A.Example:443 HTTP/1.1\\r\\nHost: A.Example:443\\r\\n\\r\\n | CONNECT A.Example:443",
      "CONNECT [2001:db8::8]:9871 HTTP/1.1\\r\\nHost: [2001:db8::8]:9871\\r\\n\\r\\n | CONNECT [2001:db8::8]:9871"
  })
  void namesaConnectTargetAndAnAsteriskAsTheClientSentThem(String head, String subject, @TempDir Path socketDirectory) throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.denyAll("nothing leaves")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, socketDirectory, head.replace("\\r\\n", "\r\n")
          .replace("{own}", "127.0.0.1:" + proxy.port()));
    }

    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .isNotEmpty()
        .allSatisfy(line -> assertThat(line)
            .startsWith(subject + " "));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void spellsaConnectTargetTheSameInItsDecisionAndItsRefusal(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      connector.exchange(proxy, socketDirectory, "CONNECT [2001:DB8::7]:443 HTTP/1.1\r\nHost: [2001:DB8::7]:443\r\n\r\n");
    }

    assertThat(diagnostics)
        .contains("CONNECT [2001:DB8::7]:443 decision=ALLOW", "CONNECT [2001:DB8::7]:443 refused=502 name does not resolve");
  }

  @ParameterizedTest
  @MethodSource("requestsJettyRefusesAfterReadingTheTarget")
  void namesTheTargetInJettysOwnRefusalLineWhereJettyReadOne(
      ProxyConnector connector,
      String request,
      String subject,
      @TempDir Path socketDirectory
  ) throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      connector.exchange(proxy, socketDirectory, request);
    }

    assertThat(diagnostics)
        .anyMatch(line -> line.startsWith(subject + " refused="));
  }

  static Stream<Arguments> requestsJettyRefusesAfterReadingTheTarget() {
    List<List<String>> requests = List.of(
        List.of("GET http://allowed.example/v1 HTTP/1.1\r\nHost: allowed.example\r\nExpect: nope\r\nConnection: close\r\n\r\n",
            "HTTP GET http://allowed.example/v1"),
        List.of("POST http://allowed.example/v1 HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP POST http://allowed.example/v1"),
        List.of("CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\nExpect: nope\r\n\r\n",
            "CONNECT allowed.example:443")
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .map(request -> Arguments.of(connector, request.get(0), request.get(1))));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("failedUpstreamExchanges")
  void writesWhyAnUpstreamExchangeFailedInWordsAndNamesNoAddress(
      UpstreamFailureOrigin origin,
      ProxyConnector connector,
      String request,
      int status,
      String line,
      @TempDir Path socketDirectory
  ) throws Exception {
    String response;
    try (
        RunningOrigin running = origin.start();
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, running.resolver()
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, request);
    }

    assertThat(response)
        .startsWith("HTTP/1.1 " + status + " ");
    assertThat(diagnostics)
        .filteredOn(each -> each.contains(" refused=") || each.contains(" failed-"))
        .containsExactly(line);
  }

  static Stream<Arguments> failedUpstreamExchanges() {
    String forward = "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n";
    String tunnel = "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n";
    String forwardLine = "HTTP GET http://allowed.example/ refused=";
    String tunnelLine = "CONNECT allowed.example:443 refused=";
    List<Arguments> rows = List.of(
        Arguments.of(UpstreamFailureOrigin.CLOSED_PORT, forward, 502, forwardLine + "502 connection refused"),
        Arguments.of(UpstreamFailureOrigin.CLOSED_PORT, tunnel, 502, tunnelLine + "502 connection refused"),
        Arguments.of(UpstreamFailureOrigin.CLOSES_SILENTLY, forward, 502, forwardLine + "502 closed before a response"),
        Arguments.of(UpstreamFailureOrigin.RESETS, forward, 502, forwardLine + "502 closed before a response"),
        Arguments.of(UpstreamFailureOrigin.ANSWERS_GARBAGE, forward, 502, forwardLine + "502 a response it cannot read"),
        Arguments.of(UpstreamFailureOrigin.ENDS_INSIDE_ITS_HEAD, forward, 502, forwardLine + "502 a response it cannot read"),
        Arguments.of(UpstreamFailureOrigin.NO_SUCH_NAME, forward, 502, forwardLine + "502 name does not resolve"),
        Arguments.of(UpstreamFailureOrigin.NO_SUCH_NAME, tunnel, 502, tunnelLine + "502 name does not resolve"),
        Arguments.of(UpstreamFailureOrigin.LOOKUP_TIMES_OUT, forward, 502, forwardLine + "502 name does not resolve"),
        Arguments.of(UpstreamFailureOrigin.LOOKUP_TIMES_OUT, tunnel, 502, tunnelLine + "502 name does not resolve"),
        Arguments.of(UpstreamFailureOrigin.CONNECT_TIMES_OUT, forward, 504, forwardLine + "504 connect timeout"),
        Arguments.of(UpstreamFailureOrigin.CONNECT_TIMES_OUT, tunnel, 504, tunnelLine + "504 connect timeout")
    );
    return rows.stream()
        .flatMap(row -> Stream.of(ProxyConnector.values())
            .map(connector -> {
              Object[] values = row.get();
              return Arguments.of(values[0], connector, values[1], values[2], values[3]);
            }));
  }

  @ParameterizedTest(name = "{0}{1} {2}")
  @CsvSource(delimiter = '|', value = {
      "preset.example | / | CLOSES_SILENTLY | refused=502 closed before a response",
      "allowed.example | /reset | CLOSES_SILENTLY | refused=502 closed before a response",
      "allowed.example | /account/reset | ENDS_THE_BODY_EARLY | failed-after-head 200 closed before the response ended",
      "preset.example | / | ENDS_THE_BODY_EARLY | failed-after-head 200 closed before the response ended",
      "allowed.example | / | ENDS_THE_BODY_EARLY_AFTER_A_RESET_PHRASE | failed-after-head 200 closed before the response ended",
      "timeout.example | /timeout | CLOSES_SILENTLY | refused=502 closed before a response"
  })
  void choosesItsWordsByWhatFailedWhateverTheNamePathOrPhraseInTheExchangeSays(
      String host,
      String path,
      UpstreamFailureOrigin origin,
      String words,
      @TempDir Path socketDirectory
  ) throws Exception {
    try (
        RunningOrigin running = origin.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, running.resolver()
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://" + host + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .containsExactly("HTTP GET http://" + host + path + " " + words);
  }

  @Test
  void namesaRequestBodyJettyCannotFrameAsTheClientsRequest(@TempDir Path socketDirectory) throws Exception {
    try (
        RunningOrigin running = UpstreamFailureOrigin.HOLDS.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, running.resolver()
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory,
          "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n"
      );
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .containsExactly("HTTP POST http://allowed.example/ refused=502 the client's request ended early");
  }

  @Test
  void namesAnOriginThatResetsWhileTheBodyIsSentAsTheOriginAndNotTheClientsRequest(@TempDir Path socketDirectory)
      throws Exception {
    try (
        RunningOrigin resetting = UpstreamFailureOrigin.RESETS.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, resetting.resolver()
        );
        Socket client = sent(proxy, "POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: "
            + UPLOAD_BYTES + "\r\n\r\n")
    ) {
      sendBodyUntilRefused(client);
      answerBeforeEnd(client);
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .containsExactly("HTTP POST http://allowed.example/upload refused=502 closed before a response");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersa502ForAnUploadWhoseOriginResetsWhileTheProxyWaitsForMoreOfItsBody(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String answer;
    try (
        ResettingOrigin origin = ResettingOrigin.start(PART_OF_AN_UPLOAD_BYTES);
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, origin.resolver()
        );
        ProxyConversation client = connector.open(proxy, socketDirectory)
    ) {
      client.send("POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: " + UPLOAD_BYTES + "\r\n\r\n");
      client.send(new byte[PART_OF_AN_UPLOAD_BYTES]);
      origin.awaitRead();
      origin.reset();
      answer = client.readHead();
    }

    assertThat(answer)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .singleElement()
        .asString()
        .startsWith("HTTP POST http://allowed.example/upload refused=502 ");
  }

  @Test
  void answersa502ForAnUploadWhoseBodyMoreArrivesAfterTheUpstreamFailedIt() throws Exception {
    Server server = new Server();
    CountDownLatch failed = new CountDownLatch(1);
    String answer;
    try (
        ResettingOrigin origin = ResettingOrigin.start(PART_OF_AN_UPLOAD_BYTES);
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            InetAddress.getLoopbackAddress(), List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), "body", diagnostics::add,
            origin.resolver(), server
        )
    ) {
      server.getContainedBeans(org.eclipse.jetty.client.HttpClient.class)
          .forEach(client -> client.getRequestListeners()
              .addFailureListener((request, failure) -> failed.countDown()));
      try (Socket client = sent(proxy, "POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: "
          + UPLOAD_BYTES + "\r\n\r\n")) {
        client.getOutputStream()
            .write(new byte[PART_OF_AN_UPLOAD_BYTES]);
        origin.awaitRead();
        origin.reset();
        failed.await();
        client.getOutputStream()
            .write(new byte[PART_OF_AN_UPLOAD_BYTES]);
        client.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
        answer = new String(client.getInputStream()
            .readNBytes(12), StandardCharsets.ISO_8859_1);
      }
    }

    assertThat(answer)
        .isEqualTo("HTTP/1.1 502");
  }

  @Test
  void leavesTheWhole502ReadableOverTheUnixSocketToaClientWhoseUploadWriteFailsFirst(@TempDir Path socketDirectory) throws Exception {
    ProxyConnector connector = ProxyConnector.UNIX_DOMAIN;
    String answer;
    try (
        ResettingOrigin origin = ResettingOrigin.start(PART_OF_AN_UPLOAD_BYTES);
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, origin.resolver()
        );
        ProxyConversation client = connector.open(proxy, socketDirectory)
    ) {
      client.send("POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: " + UPLOAD_BYTES + "\r\n\r\n");
      origin.reset();
      writeUntilItFails(client);
      answer = client.readHead();
    }

    assertThat(answer)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .singleElement()
        .asString()
        .startsWith("HTTP POST http://allowed.example/upload refused=502 ");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("uploadsAnsweredBeforeTheirBodyEnded")
  void letsaClientStillWritingItsUploadReadTheWholeAnswerWrittenBeforeItsBodyEnded(
      String kind,
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    UploadAfterAnswer upload = uploadAfterAnswer(kind, connector, socketDirectory, InputDrain.DRAIN_BYTES / 2, 0);

    assertThat(upload.failure())
        .isNull();
    assertThat(upload.endedBeforeWrites())
        .isTrue();
    assertThat(upload.written())
        .isEqualTo(InputDrain.DRAIN_BYTES / 2);
    assertThat(upload.answer())
        .startsWith("HTTP/1.1 " + ("deny".equals(kind) ? "403" : "502") + " ");
    assertThat(HttpTester.parseResponse(upload.answer())
        .getContent())
        .isNotEmpty();
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("uploadsAnsweredBeforeTheirBodyEnded")
  void stopsReadingTheRestOfAnUploadAfterItsByteBound(String kind, ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    UploadAfterAnswer upload = uploadAfterAnswer(kind, connector, socketDirectory, 4 * InputDrain.DRAIN_BYTES, 0);
    System.out.println("[upload byte bound] " + kind + " " + connector + " client wrote " + upload.written() + " bytes after the answer, "
        + "the drain discarded " + upload.discarded() + " and ended by " + upload.drainEndedBy());

    assertThat(upload.failure())
        .isNotNull();
    assertThat(upload.drainEndedBy())
        .contains(DrainEnd.BYTE_BOUND);
    assertThat(upload.discarded())
        .isGreaterThan(InputDrain.DRAIN_BYTES)
        .isLessThanOrEqualTo(InputDrain.DRAIN_BYTES + DRAIN_READ_BYTES);
    assertThat(upload.answer())
        .startsWith("HTTP/1.1 ");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("uploadsAnsweredBeforeTheirBodyEnded")
  void stopsReadingTheRestOfAnUploadAfterItsTimeBound(String kind, ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    UploadAfterAnswer upload = uploadAfterAnswer(kind, connector, socketDirectory, InputDrain.DRAIN_BYTES, SLOW_PART_MILLIS);

    assertThat(upload.failure())
        .isNotNull();
    assertThat(upload.failedAfterRequestMillis())
        .isGreaterThanOrEqualTo(InputDrain.DRAIN_MILLIS);
    assertThat(upload.drainEndedBy())
        .contains(DrainEnd.TIME_BOUND);
    assertThat(upload.answer())
        .startsWith("HTTP/1.1 ");
  }

  @Test
  void keepsReadingaClientThatFallsSilentAfterItsAnswerUntilTheTimeBoundAndNoLonger() throws Exception {
    Server server = new Server();
    Throwable early;
    boolean closed;
    long closedAfterMillis;
    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            InetAddress.getLoopbackAddress(), List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "silent", diagnostics::add,
            EVERY_HOST_ON_LOOPBACK, server
        );
        Socket client = sent(proxy, "POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: "
            + 8 * InputDrain.DRAIN_BYTES + "\r\n\r\n")
    ) {
      final long started = System.nanoTime();
      client.getInputStream()
          .readAllBytes();
      client.getOutputStream()
          .write(new byte[PART_OF_AN_UPLOAD_BYTES]);
      Thread.sleep(InputDrain.DRAIN_MILLIS / 2);
      early = writeTwice(client);
      ServerConnector listener = (ServerConnector) server.getConnectors()[0];
      awaitTrue(() -> listener.getConnectedEndPoints()
          .isEmpty());
      closed = listener.getConnectedEndPoints()
          .isEmpty();
      closedAfterMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    }

    assertThat(early)
        .isNull();
    assertThat(closed)
        .isTrue();
    assertThat(closedAfterMillis)
        .isGreaterThanOrEqualTo(InputDrain.DRAIN_MILLIS);
  }

  @Test
  void closesAsSoonAsaClientEndsTheUploadItWasStillWriting() throws Exception {
    Server server = new Server();
    boolean closedBeforeTheBound;
    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            InetAddress.getLoopbackAddress(), List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "ended", diagnostics::add,
            EVERY_HOST_ON_LOOPBACK, server
        )
    ) {
      try (
          Socket client = sent(proxy, "POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: "
              + 8 * InputDrain.DRAIN_BYTES + "\r\n\r\n")
      ) {
        client.getInputStream()
            .readAllBytes();
        client.getOutputStream()
            .write(new byte[PART_OF_AN_UPLOAD_BYTES]);
      }
      ServerConnector listener = (ServerConnector) server.getConnectors()[0];
      long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(InputDrain.DRAIN_MILLIS / 2);
      while (!listener.getConnectedEndPoints()
          .isEmpty() && System.nanoTime() < deadline) {
        Thread.sleep(POLL_MILLIS);
      }
      closedBeforeTheBound = listener.getConnectedEndPoints()
          .isEmpty();
    }

    assertThat(closedBeforeTheBound)
        .isTrue();
  }

  @Test
  void closesaTunnelWhoseOriginResetAtOnceWithoutDrainingIt() throws Exception {
    Throwable failure = null;
    CountDownLatch established = new CountDownLatch(1);
    try (ServerSocket origin = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> resetOnceEstablished(origin, established));
      try (
          SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
              InetAddress.getLoopbackAddress(), List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), "tunnel",
              diagnostics::add, ReportedResolver.answering(
                  List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.getLocalPort()))
              )
          );
          Socket client = sent(proxy, "CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n")
      ) {
        byte[] answer = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThat(client.getInputStream()
            .readNBytes(answer.length))
            .isEqualTo(answer);
        established.countDown();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(InputDrain.DRAIN_MILLIS / 2);
        while (failure == null && System.nanoTime() < deadline) {
          failure = writeTwice(client);
          Thread.sleep(POLL_MILLIS);
        }
      }
    }

    assertThat(failure)
        .isNotNull();
  }

  private static void resetOnceEstablished(ServerSocket origin, CountDownLatch established) {
    try (Socket accepted = origin.accept()) {
      established.await();
      accepted.setSoLinger(true, 0);
    } catch (IOException closed) {
      return;
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static Throwable writeTwice(Socket client) {
    try {
      client.getOutputStream()
          .write(new byte[1]);
      client.getOutputStream()
          .write(new byte[1]);
      return null;
    } catch (IOException ended) {
      return ended;
    }
  }

  static Stream<Arguments> uploadsAnsweredBeforeTheirBodyEnded() {
    return Stream.of("deny", "origin-reset")
        .flatMap(kind -> Stream.of(ProxyConnector.values())
            .map(connector -> Arguments.of(kind, connector)));
  }

  private UploadAfterAnswer uploadAfterAnswer(
      String kind,
      ProxyConnector connector,
      Path socketDirectory,
      long bytesAfterAnswer,
      long pauseMillis
  ) throws Exception {
    boolean deny = "deny".equals(kind);
    Server server = new Server();
    try (
        ResettingOrigin origin = ResettingOrigin.start(PART_OF_AN_UPLOAD_BYTES);
        SandboxProxyServer proxy = connector.start(socketDirectory,
            List.of(deny ? NetworkRule.denyAll("nothing leaves") : NetworkRule.allowHost("*", "every host")), Optional.empty(),
            diagnostics::add, origin.resolver(), server);
        ProxyConversation client = connector.open(proxy, socketDirectory)
    ) {
      final long started = System.nanoTime();
      client.send("POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: " + 8 * InputDrain.DRAIN_BYTES
          + "\r\n\r\n");
      final Utf8HostEndPoint proxySide = ProxyConnections.proxySide(server);
      client.send(new byte[PART_OF_AN_UPLOAD_BYTES]);
      if (!deny) {
        origin.awaitRead();
        origin.reset();
      }
      String answer = client.readHead();
      Matcher length = CONTENT_LENGTH.matcher(answer);
      byte[] body = client.input()
          .readNBytes(length.find() ? Integer.parseInt(length.group(1)) : 0);
      boolean endedBeforeWrites = client.input()
          .read() < 0;
      byte[] part = new byte[UPLOAD_PART_BYTES];
      long written = 0;
      Throwable failure = null;
      long failedAt = 0;
      try {
        while (written < bytesAfterAnswer) {
          client.send(part);
          written += part.length;
          if (pauseMillis > 0) {
            Thread.sleep(pauseMillis);
          }
        }
      } catch (IOException ended) {
        failure = ended;
        failedAt = System.nanoTime();
      }
      Optional<InputDrain> drain = Optional.ofNullable(proxySide.draining());
      awaitTrue(() -> drain.flatMap(InputDrain::endedBy)
          .isPresent());
      return new UploadAfterAnswer(answer + new String(body, StandardCharsets.ISO_8859_1), endedBeforeWrites, written, failure,
          failure == null ? -1 : TimeUnit.NANOSECONDS.toMillis(failedAt - started), drain.map(InputDrain::discarded)
          .orElse(-1L), drain.flatMap(InputDrain::endedBy));
    }
  }

  @Test
  void writesOneLineSayingSoForaClientThatGoesAwayInsideItsUpload(@TempDir Path socketDirectory) throws Exception {
    try (
        RunningOrigin holding = UpstreamFailureOrigin.HOLDS.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, holding.resolver()
        )
    ) {
      try (
          Socket client = sent(proxy, "POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: "
              + UPLOAD_BYTES + "\r\n\r\n")
      ) {
        client.getOutputStream()
            .write(new byte[PART_OF_AN_UPLOAD_BYTES]);
        awaitTrue(() -> holding.accepted() > 0);
      }
      awaitTrue(() -> diagnostics.stream()
          .anyMatch(line -> line.contains(" refused=") || line.contains(" failed-")));
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .containsExactly("HTTP POST http://allowed.example/upload failed-without-answer the client's request ended early");
  }

  @Test
  void writesOneLineSayingSoForaClientThatGoesAwayInsideItsUploadToaSlowOrigin(@TempDir Path socketDirectory) throws Exception {
    try (
        RunningOrigin slow = UpstreamFailureOrigin.READS_SLOWLY.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, slow.resolver()
        )
    ) {
      try (
          Socket client = sent(proxy, "POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: "
              + UPLOAD_BYTES + "\r\n\r\n")
      ) {
        for (int part = 0; part < 4; part++) {
          client.getOutputStream()
              .write(new byte[PART_OF_AN_UPLOAD_BYTES / 4]);
          Thread.sleep(250);
        }
        awaitTrue(() -> slow.accepted() > 0);
      }
      awaitTrue(() -> diagnostics.stream()
          .anyMatch(line -> line.contains(" refused=") || line.contains(" failed-")));
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .containsExactly(
            "HTTP POST http://allowed.example/upload failed-without-answer the client's request ended early"
        );
  }

  @Test
  void writesOneLineByTheCloseForaClientThatLeavesWhileTheProxyWaitsForTheOrigins100(@TempDir Path socketDirectory)
      throws Exception {
    RunningOrigin slow = UpstreamFailureOrigin.READS_SLOWLY.start();
    SandboxProxyServer proxy = startedProxy(
        ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, slow.resolver()
    );
    try (slow) {
      try (
          Socket client = sent(
              proxy, "POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nExpect: 100-continue\r\nContent-Length: "
                  + UPLOAD_BYTES + "\r\n\r\n"
          )
      ) {
        client.getOutputStream()
            .write(new byte[PART_OF_AN_UPLOAD_BYTES]);
        awaitTrue(() -> slow.accepted() > 0);
      }
    } finally {
      proxy.close();
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .containsExactly("HTTP POST http://allowed.example/upload failed-without-answer the sandbox proxy closed");
  }

  private static void writeUntilItFails(ProxyConversation client) {
    byte[] part = new byte[PART_OF_AN_UPLOAD_BYTES];
    try {
      for (long sent = 0; sent < UPLOAD_BYTES; sent += part.length) {
        client.send(part);
      }
    } catch (IOException ended) {
      return;
    }
  }

  private static void sendBodyUntilRefused(Socket client) {
    byte[] part = new byte[PART_OF_AN_UPLOAD_BYTES];
    try {
      for (long sent = 0; sent < UPLOAD_BYTES; sent += part.length) {
        client.getOutputStream()
            .write(part);
      }
    } catch (IOException refused) {
      return;
    }
  }

  private static void awaitTrue(BooleanSupplier condition) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(EXCHANGE_TIMEOUT_MILLIS);
    while (!condition.getAsBoolean() && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "allowed.example:65536 | Bad port",
      "allowed.example:-1 | Bad port",
      "allowed.example: | Blank port",
      ":443 | Bad Authority",
      "[allowed.example:443 | Bad IPv6 host",
      "allowed.example::443 | Bad IPv6 host"
  })
  void keepsJettysOwnFixedReasonForaConnectTargetItCannotParse(String target, String reason, @TempDir Path socketDirectory)
      throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, socketDirectory, "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .containsExactly("CONNECT " + target + " refused=400 " + reason);
  }

  @Test
  void releasesWhatItHoldsBesideItsPortWhenItCloses(@TempDir Path socketDirectory) {
    AtomicInteger released = new AtomicInteger();
    SandboxProxyServer proxy = startedProxy(ProxyConnector.TCP, List.of(NetworkRule.denyAll("nothing leaves")), socketDirectory);
    proxy.closesAlso(released::incrementAndGet);

    proxy.close();

    assertThat(released)
        .hasValue(1);
  }

  @Test
  void namesTheAddressItCannotListenOnWhenTheGivenLoopbackCannotBeBound() throws Exception {
    InetAddress elsewhere = InetAddress.ofLiteral("192.0.2.1");

    assertThatThrownBy(() -> SandboxProxyServer.startOnLoopback(
        elsewhere, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "proxy-test", diagnostics::add
    ))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Cannot listen on 192.0.2.1, the loopback address the proxy was given")
        .hasCauseInstanceOf(IOException.class);
  }

  @Test
  void answersOnItsLoopbackAddressAndHoldsItsPortWithoutListeningOnEveryOtherAddress() throws Exception {
    InetAddress primary = InetAddress.getLoopbackAddress();
    List<InetAddress> loopbacks = addressesOfUpInterfaces(true);
    final List<InetAddress> elsewhere = addressesOfUpInterfaces(false)
        .stream()
        .filter(SandboxProxyServerTest::bindsAtAll)
        .toList();
    List<String> boundByAnother = new ArrayList<>();
    List<String> connected = new ArrayList<>();
    String answer;
    int held;
    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            primary, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "proxy-test", diagnostics::add,
            recordingAndFailing(new ArrayList<>())
        )
    ) {
      for (InetAddress loopback : loopbacks) {
        try (ServerSocket another = new ServerSocket(proxy.port(), 1, loopback)) {
          boundByAnother.add(loopback.getHostAddress());
        } catch (IOException taken) {
          NoOp.ignore(taken);
        }
        if (!loopback.equals(primary) && connectsWithin(loopback, proxy.port())) {
          connected.add(loopback.getHostAddress());
        }
      }
      answer = answerOn(primary, proxy.port());
      held = proxy.heldAddresses();
    }

    assertThat(loopbacks)
        .contains(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("::1"));
    assertThat(boundByAnother)
        .isEmpty();
    assertThat(connected)
        .isEmpty();
    assertThat(answer)
        .isEqualTo("HTTP/1.1 403 Forbidden");
    assertThat(held)
        .isEqualTo(loopbacks.size() - 1 + elsewhere.size() + HeldBesideTheAddresses.ON_THIS_PLATFORM);
  }

  private static List<InetAddress> addressesOfUpInterfaces(boolean loopback) throws SocketException {
    return NetworkInterface.networkInterfaces()
        .filter(each -> {
          try {
            return each.isLoopback() == loopback && each.isUp();
          } catch (SocketException unreadable) {
            return false;
          }
        })
        .flatMap(NetworkInterface::inetAddresses)
        .toList();
  }

  private static boolean bindsAtAll(InetAddress address) {
    try (ServerSocketChannel probe = ServerSocketChannel.open(address instanceof Inet6Address ? StandardProtocolFamily.INET6
        : StandardProtocolFamily.INET)) {
      probe.bind(new InetSocketAddress(address, 0));
      return true;
    } catch (IOException unbindable) {
      return false;
    }
  }

  private static boolean connectsWithin(InetAddress address, int port) throws IOException {
    try (Socket client = new Socket()) {
      client.connect(new InetSocketAddress(address, port), HELD_CONNECT_MILLIS);
      return true;
    } catch (ConnectException | SocketTimeoutException notConnected) {
      return false;
    }
  }

  private static String answerOn(InetAddress loopback, int port) throws IOException {
    try (Socket client = new Socket(loopback, port)) {
      client.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
      client.getOutputStream()
          .write("GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
              .getBytes(StandardCharsets.US_ASCII));
      String answer = new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
      return answer.lines()
          .findFirst()
          .orElse("");
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("requestsCarryingaLineBreakOrControlCharacter")
  void escapesEveryControlCharacterAndLineBreakaLineCarries(String name, String request, String line, @TempDir Path socketDirectory)
      throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP,
            List.of(new NetworkRule("allowed.example", Optional.empty(), Decision.DENY, "a refused name")),
            socketDirectory,
            recordingAndFailing(new ArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, socketDirectory, request.getBytes(StandardCharsets.ISO_8859_1));
    }

    assertThat(diagnostics)
        .filteredOn(each -> !each.startsWith("proxy "))
        .containsExactly(line);
  }

  static Stream<Arguments> requestsCarryingaLineBreakOrControlCharacter() {
    String nextLine = spelled("{c2}{85}");
    String notUtf8 = spelled("{ff}");
    String lineSeparator = spelled("{e2}{80}{a8}");
    String rightToLeft = spelled("{e2}{80}{ae}");
    return Stream.of(
        Arguments.of(
            "next line in a path", "GET http://allowed.example/a" + nextLine + "b HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n",
            "HTTP GET http://allowed.example/a\\u0085b refused=400 Illegal Path Character"
        ),
        Arguments.of(
            "line separator in a path",
            "GET http://allowed.example/a" + lineSeparator + "b HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n",
            "HTTP GET http://allowed.example/a\\u2028b refused=400 Illegal Path Character"
        ),
        Arguments.of(
            "next line in a target that is no UTF-8",
            "GET http://" + notUtf8 + nextLine + ".example/ HTTP/1.1\r\nHost: " + notUtf8 + nextLine + ".example\r\nConnection: close\r\n\r\n",
            "HTTP GET http://\\xff\\u0085.example/ refused=400 the request target is no valid UTF-8"
        ),
        Arguments.of(
            "next line in a tunnel target", "CONNECT a" + nextLine + "b.example:99999 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            "CONNECT a\\u0085b.example:99999 refused=400 the request target names no host warden can read"
        ),
        Arguments.of(
            "a lone C1 byte in a tunnel target",
            "CONNECT a" + spelled("{85}") + "b.example:99999 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            "CONNECT a\\x85b.example:99999 refused=400 the request target is no valid UTF-8"
        ),
        Arguments.of(
            "a right-to-left override in a path",
            "GET http://allowed.example/a" + rightToLeft + "b HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n",
            "HTTP GET http://allowed.example/a\\u202eb refused=400 Illegal Path Character"
        ),
        Arguments.of(
            "a zero width space in a target that is no UTF-8",
            "GET http://" + notUtf8 + "a" + spelled("{e2}{80}{8b}") + "b.example/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            "HTTP GET http://\\xffa\\u200bb.example/ refused=400 the request target is no valid UTF-8"
        ),
        Arguments.of(
            "a right-to-left override in a target that is no UTF-8",
            "GET http://" + notUtf8 + "a" + rightToLeft + "b.example/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            "HTTP GET http://\\xffa\\u202eb.example/ refused=400 the request target is no valid UTF-8"
        ),
        Arguments.of(
            "a literal backslash escape in a path",
            "GET http://allowed.example/a\\x0ab" + spelled("{1}") + " HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n",
            "HTTP GET http://allowed.example/a\\\\x0ab\\x01 refused=400 Illegal character CNTL=0x1"
        ),
        Arguments.of(
            "a literal backslash escape in a target that is no UTF-8",
            "GET http://" + notUtf8 + "\\x0a.example/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            "HTTP GET http://\\xff\\\\x0a.example/ refused=400 the request target is no valid UTF-8"
        )
    );
  }

  @ParameterizedTest(name = "U+{0}")
  @ValueSource(strings = {"3164", "115F", "1160", "FFA0", "034F", "FE0F", "180B", "E0100", "17B4"})
  void escapesaDefaultIgnorableCodePointInJettysReadingAndInTheRawLayersSpelling(String hex) throws Exception {
    int codePoint = Integer.parseInt(hex, 16);
    String sent = new String(Character.toString(codePoint)
        .getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
    String escaped = DiagnosticsTarget.escaped(codePoint);

    PacedOutcome jettysReading = PacedClient.exchange(rulesDenyingOneHost(), List.of(
        "GET http://denied.example/a" + sent + "b HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
    ));
    PacedOutcome rawLayer = PacedClient.exchange(rulesDenyingOneHost(), List.of(
        "GET http://" + spelled("{ff}") + "a" + sent + "b.example/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    ));

    assertThat(escaped)
        .startsWith("\\");
    assertThat(Stream.concat(jettysReading.lines()
            .stream(), rawLayer.lines()
            .stream()))
        .isNotEmpty()
        .allSatisfy(line -> assertThat(line)
            .doesNotContain(Character.toString(codePoint))
            .contains("a" + escaped + "b"));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("charactersJettyRefusesInItsOwnReason")
  void escapesTheReasonJettyGivesForaCharacterItRefusesAsItEscapesTheTarget(String name, String request, String line)
      throws Exception {
    PacedOutcome outcome = PacedClient.exchange(rulesDenyingOneHost(), List.of(request));

    assertThat(outcome.refusals())
        .containsExactly(line);
  }

  static Stream<Arguments> charactersJettyRefusesInItsOwnReason() {
    String host = "Host: allowed.example\r\n";
    return Stream.of(
        Arguments.of("a backslash in a method", "G\\T http://allowed.example/x HTTP/1.1\r\n" + host + "\r\n",
            "HTTP G\\\\T http://allowed.example/x refused=400 Illegal character VCHAR='\\\\'"),
        Arguments.of("a backslash in a field name", "GET http://allowed.example/x HTTP/1.1\r\n" + host + "X\\Y: z\r\n\r\n",
            "HTTP GET http://allowed.example/x refused=400 Illegal character VCHAR='\\\\'"),
        Arguments.of("a quote in a field name", "GET http://allowed.example/x HTTP/1.1\r\n" + host + "X\"Y: z\r\n\r\n",
            "HTTP GET http://allowed.example/x refused=400 Illegal character VCHAR='\"'")
    );
  }

  @Test
  void boundsTheMethodOfaHeadJettyRefusesAfteraBodyTheRawLayerCannotCount() throws Exception {
    PacedOutcome outcome = PacedClient.exchange(List.of(NetworkRule.allowHost("*", "every host")), List.of(
        "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n"
            + "M".repeat(LONG_METHOD) + " http://b-later.example:99999/ HTTP/1.1\r\nHost: b-later.example:99999\r\n\r\n"
    ));

    assertThat(outcome.refusals())
        .containsExactly("HTTP " + "M".repeat(DiagnosticsTarget.MAXIMUM_METHOD_LENGTH - 3) + "... <no target> refused=400 Bad port");
  }

  @Test
  void boundsTheMethodOfaTargetTheForwardPathCannotCarry() throws Exception {
    PacedOutcome outcome = PacedClient.exchange(List.of(NetworkRule.allowHost("*", "every host")), List.of(
        "M".repeat(LONG_METHOD) + " http://allowed.example!x/p HTTP/1.1\r\nHost: allowed.example!x\r\nConnection: close\r\n\r\n"
    ));

    assertThat(outcome.refusals())
        .containsExactly("HTTP " + "M".repeat(DiagnosticsTarget.MAXIMUM_METHOD_LENGTH - 3) + "... http://allowed.example!x/p refused=unforwardable");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void namesaHostEscapedInTheTargetByTheSpellingItIsDecidedOn(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String filler = "a" + Character.toString(0x3164) + "b.example";
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.denyAll("nothing leaves")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      String request = "GET http://a%E3%85%A4b.example/v1 HTTP/1.1\r\nHost: " + filler + "\r\nConnection: close\r\n\r\n";
      connector.exchange(proxy, socketDirectory, request.getBytes(StandardCharsets.UTF_8));
    }

    assertThat(diagnostics)
        .contains("HTTP GET http://" + CanonicalHost.of(filler)
            .uriHost() + "/v1 decision=DENY");
  }

  @Test
  void namesNoTargetForaTunnelTargetJettyCannotReadWhereTheRawLayerKeptNoHead() throws Exception {
    PacedOutcome outcome = PacedClient.exchange(List.of(NetworkRule.allowHost("*", "every host")), List.of(
        "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n"
            + "CONNECT /x HTTP/1.1\r\nHost: b-later.example:443\r\n\r\n"
    ));
    if (outcome.refusals()
        .isEmpty()) {
      System.out.println("[no target] no refusal line, statuses " + outcome.statuses() + ", lines " + outcome.lines()
          + ", raw layer kept " + outcome.rawHeads());
    }

    assertThat(outcome.refusals())
        .singleElement()
        .satisfies(line -> assertThat(line)
            .isEqualTo("HTTP <no target> refused=400 Bad Authority"));
  }

  @Test
  void writesaFailureAfterTheHeadWithItsStatusForaClientThatLeavesInsideItsUploadOnceItsHeadWasWritten() throws Exception {
    try (ServerSocket origin = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> answerTheHeadAndReadOn(origin));
      try (
          SandboxProxyServer proxy = ProxyConnector.TCP.start(
              null, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
              everyHostOn(origin.getLocalPort())
          )
      ) {
        try (Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())) {
          client.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
          client.getOutputStream()
              .write(("POST http://held.example/ HTTP/1.1\r\nHost: held.example\r\nContent-Length: " + UPLOAD_BYTES + "\r\n\r\n")
                  .getBytes(StandardCharsets.US_ASCII));
          client.getOutputStream()
              .write(new byte[PART_OF_AN_UPLOAD_BYTES]);

          assertThat(new ProxyConversation(client.getInputStream(), client.getOutputStream(), client).readHead())
              .startsWith("HTTP/1.1 200 ");
        }
        awaitTrue(() -> diagnostics.stream()
            .anyMatch(line -> line.contains(" failed-")));
      }
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" failed-") || line.contains(" refused="))
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("HTTP POST http://held.example/ failed-after-head 200 "));
  }

  private static void answerTheHeadAndReadOn(ServerSocket origin) {
    try (Socket accepted = origin.accept()) {
      accepted.getInputStream()
          .read(new byte[PART_OF_AN_UPLOAD_BYTES]);
      accepted.getOutputStream()
          .write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
      accepted.getOutputStream()
          .flush();
      accepted.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
      while (accepted.getInputStream()
          .read(new byte[PART_OF_AN_UPLOAD_BYTES]) >= 0) {
        continue;
      }
    } catch (IOException ended) {
      return;
    }
  }

  @Test
  void writesItsOwnStartAndStopLinesWithItsSocketPathEscaped(@TempDir Path socketDirectory) {
    Path socket = socketDirectory.resolve("a\nb" + Character.toString(0x202e) + "c\\d.sock");
    String spelled = DiagnosticsTarget.escaped(socket.toString());

    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnUnixSocket(
            socket, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "own lines", diagnostics::add
        )
    ) {
      assertThat(diagnostics)
          .hasSize(1);
    }

    assertThat(spelled)
        .endsWith("a\\x0ab\\u202ec\\\\d.sock");
    assertThat(diagnostics)
        .containsExactly("proxy started unixDomainSocket=" + spelled, "proxy stopped unixDomainSocket=" + spelled);
  }

  @Test
  void releasesEveryPortItHeldWhenItsServerCannotStartServing() throws IOException {
    Server tooFewThreads = new Server(new QueuedThreadPool(2, 1));
    long before = openDescriptors();

    assertThatThrownBy(() -> SandboxProxyServer.startOnLoopback(
        InetAddress.getLoopbackAddress(), List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "proxy-test",
        diagnostics::add, EVERY_HOST_ON_LOOPBACK, tooFewThreads
    ))
        .isInstanceOf(SandboxEstablishmentException.class);
    List<ServerConnector> held = Stream.of(tooFewThreads.getConnectors())
        .map(ServerConnector.class::cast)
        .toList();
    assertThat(held)
        .isNotEmpty()
        .allSatisfy(connector -> assertThat(connector.isOpen())
            .isFalse());
    assertThat(held.stream()
        .map(connector -> binds(InetAddress.ofLiteral(connector.getHost()), connector.getPort()))
        .toList())
        .containsOnly(true);
    int port = held.getFirst()
        .getPort();
    assertThat(addressesOfUpInterfaces(true).stream()
        .map(loopback -> binds(loopback, port))
        .toList())
        .containsOnly(true);
    assertThat(openDescriptors())
        .isLessThanOrEqualTo(before);
  }

  @Test
  void releasesEveryPortItHeldWhenItsStartLineCannotBeWritten() throws IOException {
    List<Integer> ports = new CopyOnWriteArrayList<>();
    long before = openDescriptors();

    assertThatThrownBy(() -> SandboxProxyServer.startOnLoopback(
        InetAddress.getLoopbackAddress(), List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "proxy-test", line -> {
          ports.add(Integer.parseInt(line.substring(line.indexOf('=') + 1)));
          throw new IllegalStateException("the line cannot be written");
        }
    ))
        .hasMessage("the line cannot be written")
        .satisfies(failure -> assertThat(failure.getSuppressed())
            .singleElement()
            .satisfies(closing -> assertThat(closing)
                .hasMessage("the line cannot be written")));
    assertThat(ports)
        .isNotEmpty()
        .allSatisfy(port -> assertThat(binds(InetAddress.getLoopbackAddress(), port))
            .isTrue());
    assertThat(openDescriptors())
        .isLessThanOrEqualTo(before);
  }

  private static boolean binds(InetAddress address, int port) {
    try (ServerSocket socket = new ServerSocket()) {
      socket.bind(new InetSocketAddress(address, port));
      return true;
    } catch (IOException taken) {
      return false;
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"diagnostics", "rules", "askHandler", "attributionHint", "upstreamResolver"})
  void bindsNothingAndReleasesEveryPortWhenaCollaboratorItNeedsIsMissing(String missing) throws IOException {
    List<NetworkRule> rules = missing.equals("rules") ? null : List.of(NetworkRule.denyAll("nothing leaves"));
    Optional<NetworkAskHandler> ask = missing.equals("askHandler") ? null : Optional.empty();
    String hint = missing.equals("attributionHint") ? null : "proxy-test";
    Consumer<String> lines = missing.equals("diagnostics") ? null : diagnostics::add;
    ReportingResolver resolver = missing.equals("upstreamResolver") ? null : EVERY_HOST_ON_LOOPBACK;
    long before = openDescriptors();

    assertThatThrownBy(() -> SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), rules, ask, hint, lines, resolver))
        .isInstanceOf(NullPointerException.class)
        .hasMessage(missing + " must not be null");
    assertThat(openDescriptors())
        .isLessThanOrEqualTo(before);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"diagnostics", "rules", "askHandler", "attributionHint", "upstreamResolver"})
  void createsNoSocketWhenaCollaboratorTheUnixSocketProxyNeedsIsMissing(String missing, @TempDir Path socketDirectory) {
    List<NetworkRule> rules = missing.equals("rules") ? null : List.of(NetworkRule.denyAll("nothing leaves"));
    Optional<NetworkAskHandler> ask = missing.equals("askHandler") ? null : Optional.empty();
    String hint = missing.equals("attributionHint") ? null : "proxy-test";
    Consumer<String> lines = missing.equals("diagnostics") ? null : diagnostics::add;
    ReportingResolver resolver = missing.equals("upstreamResolver") ? null : EVERY_HOST_ON_LOOPBACK;
    Path socket = socketDirectory.resolve("proxy.sock");

    assertThatThrownBy(() -> SandboxProxyServer.startOnUnixSocket(socket, rules, ask, hint, lines, resolver))
        .isInstanceOf(NullPointerException.class)
        .hasMessage(missing + " must not be null");
    assertThat(socket)
        .doesNotExist();
  }

  @Test
  void boundsTheMethodEveryLineCarries(@TempDir Path socketDirectory) throws Exception {
    String method = "M".repeat(6000);
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory,
            recordingAndFailing(new ArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, method + " http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"
      );
      String notUtf8 = spelled("fa{ff}.example");
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory,
          (method + " http://" + notUtf8 + "/ HTTP/1.1\r\nHost: " + notUtf8 + "\r\nConnection: close\r\n\r\n")
              .getBytes(StandardCharsets.ISO_8859_1)
      );
    }

    String cut = "HTTP " + "M".repeat(DiagnosticsTarget.MAXIMUM_METHOD_LENGTH - 3) + "... ";
    assertThat(diagnostics)
        .filteredOn(each -> !each.startsWith("proxy "))
        .containsExactly(
            cut + "http://allowed.example/ decision=ALLOW",
            cut + "http://allowed.example/ refused=502 name does not resolve",
            cut + "http://fa\\xff.example/ refused=400 the request target is no valid UTF-8"
        );
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "GET http://a^b.example/ HTTP/1.1 | Host: a^b.example | HTTP GET http://a^b.example/ refused=400 Bad authority",
      "GET http://a.example:80:80/ HTTP/1.1 | Host: a.example:80:80 | HTTP GET http://a.example:80:80/ refused=400 Bad authority",
      "GET / HTTP/1.1 | X-None: none | HTTP GET / refused=400 No Host"
  })
  void keepsJettysOwnFixedReasonForaForwardTargetItCannotRead(String requestLine, String field, String line, @TempDir Path socketDirectory)
      throws Exception {
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, socketDirectory, requestLine + "\r\n" + field + "\r\nConnection: close\r\n\r\n");
    }

    assertThat(diagnostics)
        .filteredOn(each -> each.contains(" refused="))
        .containsExactly(line);
  }

  @Test
  void boundsTheTargetOfEveryTunnelAndUnforwardableLine(@TempDir Path socketDirectory) throws Exception {
    String longHost = String.join(".", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(20), "example");
    String path = "/" + "p".repeat(300);
    for (Map.Entry<List<NetworkRule>, Long> rulesAndTheirFirstLines : List.of(
        Map.entry(List.of(NetworkRule.denyAll("nothing leaves")), 1L), Map.entry(List.of(NetworkRule.allowHost("*", "every host")), 2L)
    )) {
      List<NetworkRule> rules = rulesAndTheirFirstLines.getKey();
      long firstLines = rulesAndTheirFirstLines.getValue();
      try (
          SandboxProxyServer proxy = startedProxy(ProxyConnector.TCP, rules, socketDirectory, recordingAndFailing(new ArrayList<>()))
      ) {
        long before = writtenLineCount();
        ProxyConnector.TCP.exchange(proxy, socketDirectory, "CONNECT " + longHost + ":443 HTTP/1.1\r\nHost: " + longHost + ":443\r\n\r\n");
        awaitTrue(() -> writtenLineCount() >= before + firstLines);
        ProxyConnector.TCP.exchange(proxy, socketDirectory, "CONNECT " + longHost + " HTTP/1.1\r\nHost: " + longHost + "\r\n\r\n");
        awaitTrue(() -> writtenLineCount() >= before + firstLines + 1);
        ProxyConnector.TCP.exchange(
            proxy, socketDirectory,
            "GET http://allowed.example!x" + path + " HTTP/1.1\r\nHost: allowed.example!x\r\nConnection: close\r\n\r\n"
        );
      }
    }

    String cutHost = "CONNECT " + longHost.substring(0, DiagnosticsTarget.MAXIMUM_LENGTH - 3) + "...";
    String target = "http://allowed.example!x" + path;
    String cutPath = "HTTP GET " + target.substring(0, DiagnosticsTarget.MAXIMUM_LENGTH - 3) + "...";
    assertThat(diagnostics)
        .filteredOn(each -> !each.startsWith("proxy "))
        .containsExactly(
            cutHost + " decision=DENY", cutHost + " refused=unforwardable the target names no port", cutPath + " refused=unforwardable",
            cutHost + " decision=ALLOW", cutHost + " refused=502 name does not resolve",
            cutHost + " refused=unforwardable the target names no port", cutPath + " refused=unforwardable"
        );
  }

  @Test
  void boundsTheTargetEveryLineCarries(@TempDir Path socketDirectory) throws Exception {
    String path = "/" + "p".repeat(7000);
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP,
            List.of(NetworkRule.allowHost("allowed.example", "the one allowed host"), NetworkRule.denyAll("every other host")),
            socketDirectory,
            recordingAndFailing(new ArrayList<>())
        )
    ) {
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://allowed.example" + path + " HTTP/1.1\r\nHost: allowed.example\r\nExpect: nope\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://denied.example" + path + " HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
      );
      ProxyConnector.TCP.exchange(
          proxy, socketDirectory, "GET http://allowed.example" + path + " HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"
      );
    }

    int longest = "HTTP GET ".length() + DiagnosticsTarget.MAXIMUM_LENGTH + " refused=000 ".length() + RefusalReason.MAXIMUM_LENGTH;
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" decision="))
        .hasSize(4)
        .allSatisfy(line -> assertThat(line)
            .contains("pp...")
            .hasSizeLessThan(longest));
  }

  @Test
  void endsaKeptAliveConnectionWhoseResponseFailedAfterItsHead(@TempDir Path socketDirectory) throws Exception {
    int read;
    try (
        RunningOrigin running = UpstreamFailureOrigin.ENDS_THE_BODY_EARLY.start();
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, running.resolver()
        );
        Socket client = sent(proxy, "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
    ) {
      client.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
      byte[] buffer = new byte[4096];
      do {
        read = client.getInputStream()
            .read(buffer);
      } while (read > 0);
    }

    assertThat(read)
        .isEqualTo(-1);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void writesOnlyItsDecisionForaTunnelWhoseOriginFailsAfterTheConnect(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String established;
    String rest;
    try (
        RunningOrigin running = UpstreamFailureOrigin.RESETS.start();
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, running.resolver()
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send("CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n");
      established = conversation.readHead();
      conversation.send("bytes the origin resets on\r\n");
      rest = conversation.readToEnd();
    }

    assertThat(established)
        .startsWith("HTTP/1.1 200 ");
    assertThat(rest)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> line.startsWith("CONNECT "))
        .containsExactly("CONNECT allowed.example:443 decision=ALLOW");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void writesaFailureAfterTheHeadWithTheStatusItWroteToTheClient(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String response;
    try (
        RunningOrigin running = UpstreamFailureOrigin.ENDS_THE_BODY_EARLY.start();
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, running.resolver()
        )
    ) {
      response = connector.exchange(
          proxy, socketDirectory, "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(response)
        .startsWith("HTTP/1.1 200 ");
    assertThat(diagnostics)
        .filteredOn(each -> each.contains(" refused=") || each.contains(" failed-"))
        .containsExactly("HTTP GET http://allowed.example/ failed-after-head 200 closed before the response ended");
  }

  @Test
  void writesThatItWroteNoAnswerForaForwardInFlightAndaTunnelStillConnectingAtClose(@TempDir Path socketDirectory)
      throws Exception {
    List<Socket> filling = new ArrayList<>();
    String forwardGot;
    String tunnelGot;
    try (
        RunningOrigin holding = UpstreamFailureOrigin.HOLDS.start();
        ServerSocket neverAccepts = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())
    ) {
      fillTheBacklog(neverAccepts, filling);
      SocketAddressResolver resolver = (host, port, context, promise) -> promise.succeeded(List.of(
          host.startsWith("held") ? new InetSocketAddress(InetAddress.getLoopbackAddress(), holding.port())
              : (InetSocketAddress) neverAccepts.getLocalSocketAddress()
      ));
      SandboxProxyServer proxy = startedProxy(
          ProxyConnector.TCP, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, resolver
      );
      final Socket forward = sent(proxy, "GET http://held.example/ HTTP/1.1\r\nHost: held.example\r\n\r\n");
      final Socket tunnel = sent(proxy, "CONNECT connecting.example:443 HTTP/1.1\r\nHost: connecting.example:443\r\n\r\n");
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
      while (holding.accepted() < 1 && System.nanoTime() < deadline) {
        Thread.sleep(10);
      }
      Thread.sleep(LATE_CONNECTION_GRACE_MILLIS);

      proxy.close();

      forwardGot = answerBeforeEnd(forward);
      tunnelGot = answerBeforeEnd(tunnel);
      forward.close();
      tunnel.close();
    } finally {
      for (Socket filler : filling) {
        filler.close();
      }
    }

    assertThat(forwardGot)
        .isEmpty();
    assertThat(tunnelGot)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused=") || line.contains(" failed-"))
        .containsExactlyInAnyOrder(
            "HTTP GET http://held.example/ failed-without-answer the sandbox proxy closed",
            "CONNECT connecting.example:443 failed-without-answer the sandbox proxy closed"
        );
  }

  private static String answerBeforeEnd(Socket client) throws IOException {
    client.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
    try {
      return new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
    } catch (SocketException reset) {
      return "";
    }
  }

  private static String spelled(String spelling) {
    return CODE_POINT.matcher(spelling)
        .replaceAll(codePoint -> Character.toString(Integer.parseInt(codePoint.group(1), 16)));
  }

  private static void fillTheBacklog(ServerSocket neverAccepts, List<Socket> filling) {
    for (int i = 0; i < BACKLOG_FILLERS; i++) {
      Socket filler = new Socket();
      filling.add(filler);
      try {
        filler.connect(neverAccepts.getLocalSocketAddress(), FILLER_CONNECT_MILLIS);
      } catch (IOException backlogFull) {
        return;
      }
    }
  }

  @ParameterizedTest
  @EnumSource(ExchangeAtClose.class)
  void writesOneLinePerExchangeAtCloseNamingWhatItWroteToTheClient(ExchangeAtClose exchange) throws Exception {
    int rounds = exchange.asks() ? ASK_ROUNDS_AT_CLOSE : ROUNDS_AT_CLOSE;
    Map<String, Integer> outcomes = new TreeMap<>();
    for (int round = 0; round < rounds; round++) {
      diagnostics.clear();
      outcomes.merge(closedDuring(exchange), 1, Integer::sum);
    }

    assertThat(outcomes)
        .containsExactly(Map.entry(exchange.outcome(), rounds));
  }

  private String closedDuring(ExchangeAtClose exchange) throws Exception {
    List<Socket> filling = new ArrayList<>();
    CountDownLatch waiting = new CountDownLatch(1);
    try (
        RunningOrigin origin = originFor(exchange)
            .start();
        ServerSocket neverAccepts = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())
    ) {
      if (exchange == ExchangeAtClose.TUNNEL_CONNECTING) {
        fillTheBacklog(neverAccepts, filling);
      }
      int port = exchange == ExchangeAtClose.TUNNEL_CONNECTING ? neverAccepts.getLocalPort() : origin.port();
      SocketAddressResolver resolver = (host, requested, context, promise) -> {
        if (exchange.looksUp() || exchange.looksUpThroughAnInterrupt()) {
          waiting.countDown();
          if (!lookedUpUntilInterrupted(exchange.looksUpThroughAnInterrupt())) {
            promise.failed(new InterruptedException("lookup interrupted"));
            return;
          }
        }
        promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port)));
      };
      Optional<NetworkAskHandler> ask = exchange.asks() ? Optional.of(request -> {
        waiting.countDown();
        return new CompletableFuture<>();
      }) : Optional.empty();
      List<NetworkRule> rules = exchange.asks() ? List.of() : List.of(NetworkRule.allowHost("*", "every host"));
      SandboxProxyServer proxy = ProxyConnector.TCP.start(null, rules, ask, diagnostics::add, resolver);
      try (
          Socket client = sent(
              proxy, exchange.tunnel() ? "CONNECT held.example:443 HTTP/1.1\r\nHost: held.example:443\r\n\r\n"
                  : "GET http://held.example/ HTTP/1.1\r\nHost: held.example\r\n\r\n"
          )
      ) {
        client.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
        String head = "";
        if (exchange.readsHead()) {
          head = headOf(client);
        } else if (exchange == ExchangeAtClose.FORWARD_BEFORE_HEAD) {
          awaitTrue(() -> origin.accepted() > 0);
        } else if (exchange == ExchangeAtClose.TUNNEL_CONNECTING) {
          awaitTrue(() -> diagnostics.contains("CONNECT held.example:443 decision=ALLOW"));
        } else {
          assertThat(waiting.await(EXCHANGE_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS))
              .isTrue();
        }

        proxy.close();

        String answer = head + answerBeforeEnd(client);
        String got = answer.lines()
            .findFirst()
            .map(line -> line.startsWith("HTTP/1.1 ") ? line.substring("HTTP/1.1 ".length(), "HTTP/1.1 ".length() + 3) : line)
            .orElse("nothing");
        String lines = diagnostics.stream()
            .filter(line -> line.contains(" refused=") || line.contains(" failed-") || line.contains("decision=DENY"))
            .map(line -> line.replace("HTTP GET http://held.example/ ", "")
                .replace("CONNECT held.example:443 ", ""))
            .collect(Collectors.joining(" | "));
        return "client=" + got + " line=" + lines;
      }
    } finally {
      for (Socket filler : filling) {
        filler.close();
      }
    }
  }

  private static UpstreamFailureOrigin originFor(ExchangeAtClose exchange) {
    return exchange == ExchangeAtClose.FORWARD_AFTER_HEAD ? UpstreamFailureOrigin.SENDS_ITS_HEAD_AND_HOLDS : UpstreamFailureOrigin.HOLDS;
  }

  private static boolean lookedUpUntilInterrupted(boolean throughTheInterrupt) {
    try {
      CountDownLatch never = new CountDownLatch(1);
      never.await(LOOKUP_HELD_MILLIS, TimeUnit.MILLISECONDS);
      return true;
    } catch (InterruptedException interrupted) {
      if (!throughTheInterrupt) {
        return false;
      }
      finishAfterInterrupt();
      return true;
    }
  }

  private static String headOf(Socket client) throws IOException {
    StringBuilder head = new StringBuilder();
    while (!head.toString()
        .endsWith("\r\n\r\n")) {
      int next = client.getInputStream()
          .read();
      if (next < 0) {
        break;
      }
      head.append((char) next);
    }
    return head.toString();
  }

  @Test
  void closingTheProxyDuringLookupsEndsThemAndOpensNoConnectionToAnOrigin(@TempDir Path socketDirectory) throws Exception {
    int slowRequests = 10;
    CountDownLatch looking = new CountDownLatch(2 * slowRequests);
    CountDownLatch release = new CountDownLatch(1);
    AtomicInteger inFlight = new AtomicInteger();
    AtomicInteger accepted = new AtomicInteger();
    startedProxy(ProxyConnector.TCP, List.of(), socketDirectory)
        .close();
    try (ServerSocket origin = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> countAccepts(origin, accepted));
      final long before = openDescriptors();
      SandboxProxyServer proxy = startedProxy(
          ProxyConnector.TCP,
          List.of(NetworkRule.allowHost("*", "every host")),
          socketDirectory,
          (host, port, context, promise) -> {
            inFlight.incrementAndGet();
            looking.countDown();
            awaitThroughInterrupt(release);
            finishAfterInterrupt();
            inFlight.decrementAndGet();
            promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.getLocalPort())));
          }
      );
      List<Socket> clients = new ArrayList<>();
      for (int i = 0; i < slowRequests; i++) {
        clients.add(sent(proxy, "CONNECT slow-" + i + ".example:443 HTTP/1.1\r\nHost: slow-" + i + ".example:443\r\n\r\n"));
        clients.add(sent(proxy, "GET http://slow-" + i + ".example/ HTTP/1.1\r\nHost: slow-" + i + ".example\r\n\r\n"));
      }
      assertThat(looking.await(10, TimeUnit.SECONDS))
          .isTrue();

      proxy.close();

      final int lookingAfterClose = inFlight.get();
      for (Socket client : clients) {
        client.close();
      }
      release.countDown();
      Thread.sleep(LATE_CONNECTION_GRACE_MILLIS);
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (openDescriptors() > before && System.nanoTime() < deadline) {
        Thread.sleep(20);
      }
      assertThat(lookingAfterClose)
          .isZero();
      assertThat(accepted)
          .hasValue(0);
      assertThat(openDescriptors())
          .isLessThanOrEqualTo(before);
    }
  }

  private static Socket sent(SandboxProxyServer proxy, String request) throws IOException {
    Socket socket = new Socket(InetAddress.getLoopbackAddress(), proxy.port());
    socket.getOutputStream()
        .write(request.getBytes(StandardCharsets.US_ASCII));
    return socket;
  }

  private static void countAccepts(ServerSocket origin, AtomicInteger accepted) {
    while (!origin.isClosed()) {
      try (Socket ignored = origin.accept()) {
        accepted.incrementAndGet();
      } catch (IOException closed) {
        return;
      }
    }
  }

  private static void finishAfterInterrupt() {
    boolean interrupted = Thread.interrupted();
    try {
      Thread.sleep(LOOKUP_FINISH_MILLIS);
    } catch (InterruptedException again) {
      interrupted = true;
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitThroughInterrupt(CountDownLatch release) {
    try {
      release.await();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  @Test
  void closesTheChannelOfaTunnelWhoseConnectThrows(@TempDir Path socketDirectory) throws Exception {
    int tunnels = 40;
    long before;
    long after;
    try (
        SandboxProxyServer proxy = startedProxy(
            ProxyConnector.TCP,
            List.of(NetworkRule.allowHost("upstream.example", "a tunnel whose connect throws")),
            socketDirectory,
            (host, port, context, promise) -> promise.succeeded(List.of(InetSocketAddress.createUnresolved(host, port)))
        )
    ) {
      ProxyConnector.TCP.exchange(proxy, socketDirectory, "CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n");
      before = openDescriptors();
      for (int i = 0; i < tunnels; i++) {
        assertThat(ProxyConnector.TCP.exchange(
            proxy, socketDirectory, "CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n"
        ))
            .startsWith("HTTP/1.1 502 ");
      }
      after = openDescriptors();
    }

    assertThat(after - before)
        .isLessThan(tunnels / 2);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void tunnelsToTheFirstAddressTheResolverHandsOn(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    NowhereResolver.requireNothingListens();
    String established;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            (host, port, context, promise) -> promise.succeeded(List.of(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), upstream.port()),
                NowhereResolver.address()
            ))
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send("CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n");
      established = conversation.readHead();
    }

    assertThat(established)
        .startsWith("HTTP/1.1 200 ");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void answersaNameThatDoesNotResolveAlikeWithOrWithoutAnAddressRule(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> answers = new ArrayList<>();
    List<List<NetworkRule>> ruleSets = List.of(
        List.of(NetworkRule.allowHost("*", "every host")),
        List.of(
            new NetworkRule("192.0.2.1", Optional.empty(), Decision.DENY, "an address rule in force"),
            NetworkRule.allowHost("*", "every other host")
        )
    );
    for (List<NetworkRule> rules : ruleSets) {
      try (
          SandboxProxyServer proxy = startedProxy(
              connector, rules, socketDirectory,
              (host, port, context, promise) -> promise.failed(new UnknownHostException(host))
          )
      ) {
        answers.add(HttpTester.parseResponse(connector.exchange(
                proxy, socketDirectory,
                "GET http://nowhere.example/v1 HTTP/1.1\r\nHost: nowhere.example\r\nConnection: close\r\n\r\n"
            ))
            .getStatus() + " " + HttpTester.parseResponse(connector.exchange(
                proxy, socketDirectory, "CONNECT nowhere.example:443 HTTP/1.1\r\nHost: nowhere.example:443\r\n\r\n"
            ))
            .getStatus());
      }
    }

    assertThat(answers)
        .containsExactly("502 502", "502 502");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void closesTheConnectionAfterAnAddressRuleRefusesaTunnelThatDidNotAskForClose(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    RefusedTunnel refused = refusedTunnel(
        connector,
        List.of(
            new NetworkRule("192.0.2.1", Optional.empty(), Decision.DENY, "the denied address"),
            NetworkRule.allowHost("*", "every other host")
        ),
        socketDirectory,
        ReportedResolver.answeringOnThePortAsked(InetAddress.ofLiteral("192.0.2.1")),
        "CONNECT named.example:443 HTTP/1.1\r\nHost: named.example:443\r\n\r\n"
    );

    assertThat(refused.head())
        .startsWith("HTTP/1.1 403 ")
        .contains("\r\nConnection: close\r\n");
    assertThat(refused.rest())
        .isEqualTo("host not allowed by sandbox network policy\n");
    assertEndedThroughTheDrain(refused);
    assertThat(diagnostics)
        .contains("CONNECT named.example:443 refused=address-rule 192.0.2.1");
  }

  static Stream<Arguments> asksAnsweredEitherWayWithOrWithoutAnAddressRule() {
    List<List<NetworkRule>> ruleSets = List.of(
        List.of(),
        List.of(new NetworkRule("192.0.2.1", Optional.empty(), Decision.DENY, "an address rule in force"))
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(Decision.ALLOW, Decision.DENY)
            .flatMap(answer -> ruleSets.stream()
                .map(rules -> Arguments.of(connector, answer, rules))));
  }

  static Stream<Arguments> addressesInAnotherSpellingOfaDeniedOne() {
    List<List<String>> pairs = List.of(
        List.of("192.0.2.1", "64:ff9b::c000:201"),
        List.of("192.0.2.1", "::c000:201"),
        List.of("192.0.2.1", "2002:c000:201::1"),
        List.of("192.0.2.1", "2001:0:c633:6407::3fff:fdfe"),
        List.of("64:ff9b::c000:201", "192.0.2.1"),
        List.of("::c000:201", "192.0.2.1"),
        List.of("2002:c000:201::1", "192.0.2.1"),
        List.of("2001:0:c633:6407::3fff:fdfe", "192.0.2.1")
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> pairs.stream()
            .map(pair -> Arguments.of(connector, pair.get(0), pair.get(1))));
  }

  static Stream<Arguments> addressRulesThatLeaveLoopbackToTheNameDecision() {
    List<List<NetworkRule>> ruleSets = List.of(
        List.of(
            NetworkRule.allowHost("127.0.0.1", "the exact address"),
            new NetworkRule("64:ff9b::7f00:1", Optional.empty(), Decision.DENY, "another spelling of it"),
            NetworkRule.allowHost("*", "every other host")
        ),
        List.of(
            new NetworkRule("64:ff9b::7f00:1", Optional.of(9), Decision.DENY, "another spelling on another port"),
            NetworkRule.allowHost("*", "every other host")
        ),
        List.of(
            new NetworkRule("64:ff9b::7f00:2", Optional.empty(), Decision.DENY, "a spelling of another address"),
            NetworkRule.allowHost("*", "every other host")
        )
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> ruleSets.stream()
            .map(rules -> Arguments.of(connector, rules)));
  }

  private void assertAddressRuleRefusesBothPaths(
      ProxyConnector connector,
      List<NetworkRule> rules,
      String resolved,
      Path socketDirectory
  ) throws Exception {
    InetAddress address = InetAddress.ofLiteral(resolved);
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, rules, socketDirectory,
            ReportedResolver.answeringOnThePortAsked(address)
        )
    ) {
      forward = connector.exchange(
          proxy, socketDirectory, "GET http://named.example/v1 HTTP/1.1\r\nHost: named.example\r\nConnection: close\r\n\r\n"
      );
      tunnel = connector.exchange(
          proxy, socketDirectory, "CONNECT named.example:443 HTTP/1.1\r\nHost: named.example:443\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 403 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 403 ");
    assertThat(diagnostics)
        .contains(
            "HTTP GET http://named.example/v1 refused=address-rule " + address.getHostAddress(),
            "CONNECT named.example:443 refused=address-rule " + address.getHostAddress()
        );
  }

  static Stream<Arguments> addressDeniesWhateverNameLeadsThere() {
    List<List<NetworkRule>> ruleSets = List.of(
        List.of(
            new NetworkRule("192.0.2.1", Optional.empty(), Decision.DENY, "the denied address"),
            NetworkRule.allowHost("*", "every other host")
        ),
        List.of(
            NetworkRule.allowHost("named.example", "a name that resolves to the denied address"),
            new NetworkRule("192.0.2.1", Optional.empty(), Decision.DENY, "the denied address")
        ),
        List.of(
            new NetworkRule("::ffff:192.0.2.1", Optional.empty(), Decision.DENY, "the denied address, IPv4-mapped"),
            NetworkRule.allowHost("*", "every other host")
        )
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> ruleSets.stream()
            .map(rules -> Arguments.of(connector, rules)));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void refusesTheWebSocketHandshakeCurlSendsForWsUrlBeforeAnyDecision(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> connected = new CopyOnWriteArrayList<>();
    String head;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("k-cap.example", "the websocket host")),
            Optional.empty(),
            diagnostics::add,
            recordingAndFailing(connected)
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send("GET ws://k-cap.example/ws HTTP/1.1\r\nHost: k-cap.example\r\nUser-Agent: curl/8.18.0\r\n"
          + "Accept: */*\r\nProxy-Connection: Keep-Alive\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
          + "Sec-WebSocket-Key: HmtGDPhrHCpMc09GEjuT+w==\r\nConnection: Upgrade\r\n\r\n");
      head = conversation.readHead();
    }

    assertThat(head)
        .startsWith("HTTP/1.1 403 ");
    assertThat(diagnostics)
        .contains("HTTP GET ws://k-cap.example/ws refused=403 the forward path carries http alone");
    assertThat(connected)
        .isEmpty();
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void forwardsTheHostTheClientSentWhenItAgreesWithTheTargetInAnotherSpelling(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> responses = new ArrayList<>();
    List<String> forwardedHosts;
    int port;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            everyHostOn(upstream.port())
        )
    ) {
      port = upstream.port();
      responses.add(connector.exchange(
          proxy, socketDirectory,
          "GET http://upstream.example:" + port + "/a HTTP/1.1\r\nHost: UPSTREAM.EXAMPLE:" + port + "\r\nConnection: close\r\n\r\n"
      ));
      responses.add(connector.exchange(
          proxy, socketDirectory, "GET /b HTTP/1.1\r\nHost: UPSTREAM.Example.:" + port + "\r\nConnection: close\r\n\r\n"
      ));
      responses.add(connector.exchange(
          proxy, socketDirectory, "GET http://upstream.example/c HTTP/1.1\r\nHost: UPSTREAM.example:80\r\nConnection: close\r\n\r\n"
      ));
      responses.add(connector.exchange(proxy, socketDirectory, "GET http://UPSTREAM.example./d HTTP/1.0\r\n\r\n"));
      forwardedHosts = upstream.headers()
          .stream()
          .map(fields -> fields.get(HttpHeader.HOST))
          .toList();
    }

    assertThat(responses)
        .allMatch(response -> response.startsWith("HTTP/1.1 200 "));
    assertThat(forwardedHosts)
        .containsExactly(
            "UPSTREAM.EXAMPLE:" + port, "UPSTREAM.Example.:" + port, "UPSTREAM.example:80", "upstream.example"
        );
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void asksItsHandlerInTheCanonicalSpellingOfTheHost(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    List<String> asked = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(),
            Optional.of(request -> {
              asked.add(request.host() + ":" + request.port());
              return CompletableFuture.completedFuture(Decision.DENY);
            }),
            diagnostics::add,
            recordingAndFailing(new CopyOnWriteArrayList<>())
        )
    ) {
      connector.exchange(
          proxy, socketDirectory, "GET http://ASKED.Example./v1 HTTP/1.1\r\nHost: ASKED.Example.\r\nConnection: close\r\n\r\n"
      );
      connector.exchange(
          proxy, socketDirectory, "CONNECT [2001:DB8::7]:443 HTTP/1.1\r\nHost: [2001:DB8::7]:443\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(asked)
        .containsExactly("asked.example:80", "2001:db8:0:0:0:0:0:7:443");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void forwardsGetWithContentTypeAndNoBodyWithContentLengthZero(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    List<HttpFields> headers;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")),
            socketDirectory,
            everyHostOn(upstream.port())
        )
    ) {
      connector.exchange(
          proxy,
          socketDirectory,
          "GET http://upstream.example/a HTTP/1.1\r\nHost: upstream.example\r\nContent-Type: text/plain\r\n"
              + "Connection: close\r\n\r\n"
      );
      headers = upstream.headers();
    }

    assertThat(headers)
        .singleElement()
        .satisfies(fields -> assertThat(fields.stream()
            .map(field -> field.getLowerCaseName() + ": " + field.getValue())
            .toList())
            .containsExactlyInAnyOrder("host: upstream.example", "content-type: text/plain", "content-length: 0"));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void decidesaRawUtf8HostOnTheSpellingItsRuleIsReadInto(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(
                new NetworkRule("faß.example", Optional.empty(), Decision.DENY, "the denied name"),
                NetworkRule.allowHost("*", "every other host")
            ),
            socketDirectory,
            recordingAndFailing(new ArrayList<>())
        )
    ) {
      forward = connector.exchange(
          proxy, socketDirectory,
          "GET http://faß.example/v1 HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n"
              .getBytes(StandardCharsets.UTF_8)
      );
      tunnel = connector.exchange(
          proxy, socketDirectory,
          "CONNECT faß.example:443 HTTP/1.1\r\nHost: faß.example:443\r\n\r\n".getBytes(StandardCharsets.UTF_8)
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 403 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 403 ");
    assertThat(diagnostics)
        .contains(
            "HTTP GET http://xn--fa-hia.example/v1 decision=DENY",
            "CONNECT xn--fa-hia.example:443 decision=DENY"
        );
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void decidesaHostEscapedInTheTargetAndRawInHostAsWgetSendsIt(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    String filler = "a" + Character.toString(0x3164) + "b.example";
    String request = "GET http://a%E3%85%A4b.example/v1 HTTP/1.1\r\nHost: " + filler + "\r\nConnection: close\r\n\r\n";
    String denied;
    String allowed;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(new NetworkRule(filler, Optional.empty(), Decision.DENY, "the denied name"),
                NetworkRule.allowHost("*", "every other host")),
            socketDirectory,
            recordingAndFailing(new ArrayList<>())
        )
    ) {
      denied = connector.exchange(proxy, socketDirectory, request.getBytes(StandardCharsets.UTF_8));
    }
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost(filler, "the allowed name"), NetworkRule.denyAll("every other host")),
            socketDirectory,
            everyHostOn(upstream.port())
        )
    ) {
      allowed = connector.exchange(proxy, socketDirectory, request.getBytes(StandardCharsets.UTF_8));
    }

    assertThat(denied)
        .startsWith("HTTP/1.1 403 ");
    assertThat(allowed)
        .startsWith("HTTP/1.1 200 ");
    assertThat(diagnostics)
        .contains("HTTP GET http://ab.example/v1 decision=DENY", "HTTP GET http://ab.example/v1 decision=ALLOW");
  }

  @ParameterizedTest
  @MethodSource("requestsJettyRefusesBeforeAnyHandler")
  void saysWhyJettyRefusedaRequestBeforeAnyHandlerRan(
      ProxyConnector connector,
      String request,
      String refusal,
      @TempDir Path socketDirectory
  ) throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, recordingAndFailing(new ArrayList<>())
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, request);
    }

    assertThat(response)
        .startsWith("HTTP/1.1 400 ");
    assertThat(diagnostics)
        .anyMatch(line -> line.startsWith(refusal) && line.contains(" refused=400 "))
        .noneMatch(line -> line.contains("decision="));
  }

  @ParameterizedTest
  @MethodSource("bodiesJettyCannotFrame")
  void saysWhyJettyAnsweredaBodyItCannotFrameWith502(ProxyConnector connector, String request, @TempDir Path socketDirectory)
      throws Exception {
    String response;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, everyHostOn(upstream.port())
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, request);
    }

    assertThat(response)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("HTTP POST http://allowed.example/ refused=502 ")
            .hasSizeGreaterThan("HTTP POST http://allowed.example/ refused=502 ".length()));
  }

  @ParameterizedTest
  @MethodSource("framingsJettyRefuses")
  void forwardsNothingPipelinedBehindaRequestWhoseFramingJettyRefuses(
      ProxyConnector connector,
      String request,
      @TempDir Path socketDirectory
  ) throws Exception {
    byte[] requests = (request + "GET http://faß.example/after HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n")
        .getBytes(StandardCharsets.UTF_8);
    String response;
    List<String> forwarded;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory, everyHostOn(upstream.port())
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, requests);
      forwarded = upstream.requestLines();
    }

    assertThat(response)
        .doesNotContain("HTTP/1.1 200 ");
    assertThat(forwarded)
        .noneMatch(line -> line.contains("/after"));
  }

  static Stream<Arguments> framingsJettyRefuses() {
    String head = "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n";
    List<String> requests = List.of(
        head + "Transfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        head + "Content-Length: +5\r\n\r\nhello",
        head + "Transfer-Encoding: chunked\r\n\r\n5 x\r\nhello\r\n0\r\n\r\n"
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .map(request -> Arguments.of(connector, request)));
  }

  static Stream<Arguments> bodiesJettyCannotFrame() {
    String head = "POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n";
    List<String> requests = List.of(head + "2 \r\nab\r\n0\r\n\r\n", head + "2\nab\n0\n\n");
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .map(request -> Arguments.of(connector, request)));
  }

  @ParameterizedTest
  @MethodSource("privateOrLocalAddresses")
  void writesaLineNamingThePrivateOrLocalAddressaRequestIsRefusedForOnBothPaths(
      ProxyConnector connector,
      String address,
      @TempDir Path socketDirectory
  ) throws Exception {
    InetAddress resolved = InetAddress.getByName(address);
    String forward;
    String tunnel;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("*", "every host")),
            socketDirectory,
            new SandboxSocketAddressResolver(host -> new InetAddress[] {resolved})
        )
    ) {
      forward = connector.exchange(
          proxy, socketDirectory, "GET http://private.example/v1 HTTP/1.1\r\nHost: private.example\r\nConnection: close\r\n\r\n"
      );
      tunnel = connector.exchange(
          proxy, socketDirectory, "CONNECT private.example:443 HTTP/1.1\r\nHost: private.example:443\r\n\r\n"
      );
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 502 ");
    assertThat(tunnel)
        .startsWith("HTTP/1.1 502 ");
    assertThat(diagnostics)
        .contains(
            "HTTP GET http://private.example/v1 refused=private-or-local-address " + resolved.getHostAddress(),
            "CONNECT private.example:443 refused=private-or-local-address " + resolved.getHostAddress()
        );
  }

  static Stream<Arguments> privateOrLocalAddresses() {
    List<String> addresses = List.of("10.1.2.3", "127.0.0.2", "169.254.1.1", "100.64.0.1", "fd00::1", "64:ff9b:1::a01:203");
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> addresses.stream()
            .map(address -> Arguments.of(connector, address)));
  }

  static Stream<Arguments> requestsJettyRefusesBeforeAnyHandler() {
    List<List<String>> requests = List.of(
        List.of("GET http://a.example/ HTTP/1.1\r\nHost: a:b:c\r\nConnection: close\r\n\r\n", "HTTP "),
        List.of("GET http://a!b%zz.example/ HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", "HTTP "),
        List.of("CONNECT [2001:db8::bad%nowhere0]:443 HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n",
            "CONNECT [2001:db8::bad%nowhere0]:443")
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .map(request -> Arguments.of(connector, request.get(0), request.get(1))));
  }

  @ParameterizedTest
  @MethodSource("rawUtf8SpellingsOfAnAllowedHost")
  void grantsaRawUtf8SpellingOfTheHostItsAllowNames(
      ProxyConnector connector,
      String target,
      String host,
      @TempDir Path socketDirectory
  ) throws Exception {
    String forward;
    String established;
    List<HttpFields> headers;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = startedProxy(
            connector,
            List.of(NetworkRule.allowHost("faß.example", "the allowed name"), NetworkRule.denyAll("every other host")),
            socketDirectory,
            everyHostOn(upstream.port())
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      forward = connector.exchange(
          proxy, socketDirectory,
          ("GET http://" + target + "/v1 HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
              .getBytes(StandardCharsets.UTF_8)
      );
      headers = upstream.headers();
      conversation.send(
          ("CONNECT " + target + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
              .getBytes(StandardCharsets.UTF_8)
      );
      established = conversation.readHead();
    }

    assertThat(forward)
        .startsWith("HTTP/1.1 200 ");
    assertThat(headers)
        .singleElement()
        .satisfies(fields -> assertThat(fields.get(HttpHeader.HOST))
            .isEqualTo("xn--fa-hia.example"));
    assertThat(established)
        .startsWith("HTTP/1.1 200 ");
    assertThat(diagnostics)
        .contains("HTTP GET http://xn--fa-hia.example/v1 decision=ALLOW", "CONNECT xn--fa-hia.example:443 decision=ALLOW");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void readsEveryRawUtf8RequestOnaKeptAliveConnectionAndLeavesBodiesAlone(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String lookalike = "GET http://faß.example/inside HTTP/1.1\r\nHost: faß.example\r\n\r\n";
    byte[] lookalikeBytes = lookalike.getBytes(StandardCharsets.UTF_8);
    List<Integer> statuses = new ArrayList<>();
    List<String> requestLines;
    List<String> bodies;
    Semaphore reportedSent = new Semaphore(0);
    Server proxyServer = new Server();
    try (
        RecordingUpstream upstream = RecordingUpstream.startAnsweringOnce(reportedSent);
        SandboxProxyServer proxy = connector.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("faß.example", "the allowed name"), NetworkRule.denyAll("every other host")),
            Optional.empty(), diagnostics::add, everyHostOn(upstream.port()), proxyServer
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      proxyServer.getContainedBeans(HttpClient.class)
          .forEach(client -> client.getRequestListeners()
              .addSuccessListener(request -> reportedSent.release()));
      HttpTester.Input responses = HttpTester.from(conversation.input());
      List<String> requests = List.of(
          "GET http://faß.example/first HTTP/1.1\r\nHost: faß.example\r\n\r\n",
          "POST http://faß.example/sized HTTP/1.1\r\nHost: faß.example\r\nContent-Length: " + lookalikeBytes.length
              + "\r\n\r\n" + lookalike,
          "POST http://faß.example/chunked HTTP/1.1\r\nHost: faß.example\r\nTransfer-Encoding: chunked\r\n\r\n"
              + Integer.toHexString(lookalikeBytes.length) + "\r\n" + lookalike + "\r\n0\r\n\r\n",
          "GET http://faß.example/last HTTP/1.1\r\nHost: faß.example\r\nConnection: close\r\n\r\n"
      );
      for (String request : requests) {
        conversation.send(request.getBytes(StandardCharsets.UTF_8));
        statuses.add(HttpTester.parseResponse(responses)
            .getStatus());
      }
      requestLines = upstream.requestLines();
      bodies = upstream.bodies();
    }

    assertThat(statuses)
        .containsExactly(200, 200, 200, 200);
    assertThat(requestLines)
        .containsExactly("GET /first HTTP/1.1", "POST /sized HTTP/1.1", "POST /chunked HTTP/1.1", "GET /last HTTP/1.1");
    assertThat(bodies)
        .containsExactly("", lookalike, lookalike, "");
  }

  @ParameterizedTest
  @MethodSource("rawHostsThatNameNoHost")
  void answersaRawHostThatNamesNoHostWith400InOneLineNamingWhatTheClientSent(
      ProxyConnector connector,
      String request,
      Charset encoding,
      String line,
      @TempDir Path socketDirectory
  ) throws Exception {
    String response;
    try (
        SandboxProxyServer proxy = startedProxy(
            connector, List.of(NetworkRule.allowHost("*", "every host")), socketDirectory,
            recordingAndFailing(new ArrayList<>())
        )
    ) {
      response = connector.exchange(proxy, socketDirectory, request.getBytes(encoding));
    }

    assertThat(response)
        .startsWith("HTTP/1.1 400 ");
    assertThat(diagnostics)
        .filteredOn(each -> each.contains(" refused=") || each.contains("decision="))
        .containsExactly(line);
  }

  static Stream<Arguments> rawUtf8SpellingsOfAnAllowedHost() {
    List<List<String>> spellings = List.of(
        List.of("faß.example", "faß.example"),
        List.of("faß.example", "xn--fa-hia.example"),
        List.of("xn--fa-hia.example", "faß.example"),
        List.of("ＦＡß.example", "ＦＡß.example"),
        List.of("FAẞ.example", "faß.example")
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> spellings.stream()
            .map(spelling -> Arguments.of(connector, spelling.get(0), spelling.get(1))));
  }

  static Stream<Arguments> rawHostsThatNameNoHost() {
    String joiner = Character.toString(0x200d);
    String target = "the request target names no host warden can read";
    List<Arguments> requests = List.of(
        Arguments.of(
            "GET http://faÿ.example/ HTTP/1.1\r\nHost: faÿ.example\r\nConnection: close\r\n\r\n", StandardCharsets.ISO_8859_1,
            "HTTP GET http://fa\\xff.example/ refused=400 the request target is no valid UTF-8"
        ),
        Arguments.of(
            "CONNECT faÿ.example:443 HTTP/1.1\r\nHost: faÿ.example:443\r\nConnection: close\r\n\r\n", StandardCharsets.ISO_8859_1,
            "CONNECT fa\\xff.example:443 refused=400 the request target is no valid UTF-8"
        ),
        Arguments.of(
            "GET /v1 HTTP/1.1\r\nHost: faÿ.example\r\nConnection: close\r\n\r\n", StandardCharsets.ISO_8859_1,
            "HTTP GET /v1 refused=400 the Host header is no valid UTF-8"
        ),
        Arguments.of(
            "GET http://a" + joiner + "b.example/ HTTP/1.1\r\nHost: a" + joiner + "b.example\r\nConnection: close\r\n\r\n",
            StandardCharsets.UTF_8, "HTTP GET http://a\\u200db.example/ refused=400 " + target
        ),
        Arguments.of(
            "CONNECT ß:ß:443 HTTP/1.1\r\nHost: ß:ß:443\r\nConnection: close\r\n\r\n", StandardCharsets.UTF_8,
            "CONNECT ß:ß:443 refused=400 " + target
        ),
        Arguments.of(
            "GET http://faß.example:abc/ HTTP/1.1\r\nHost: faß.example:abc\r\nConnection: close\r\n\r\n", StandardCharsets.UTF_8,
            "HTTP GET http://faß.example:abc/ refused=400 " + target
        ),
        Arguments.of(
            "CONNECT allowed.example:{664}{664}{663} HTTP/1.1\r\nHost: allowed.example:{664}{664}{663}\r\n\r\n", StandardCharsets.UTF_8,
            "CONNECT allowed.example:{664}{664}{663} refused=400 " + target
        ),
        Arguments.of(
            "CONNECT allowed.example:{ff14}{ff14}{ff13} HTTP/1.1\r\nHost: allowed.example:{ff14}{ff14}{ff13}\r\n\r\n",
            StandardCharsets.UTF_8, "CONNECT allowed.example:{ff14}{ff14}{ff13} refused=400 " + target
        ),
        Arguments.of(
            "GET http://allowed.example:{668}{660}/ HTTP/1.1\r\nHost: allowed.example:{668}{660}\r\n\r\n", StandardCharsets.UTF_8,
            "HTTP GET http://allowed.example:{668}{660}/ refused=400 " + target
        ),
        Arguments.of(
            "GET http://{661}{662}{667}.0.0.1/ HTTP/1.1\r\nHost: {661}{662}{667}.0.0.1\r\n\r\n", StandardCharsets.UTF_8,
            "HTTP GET http://{661}{662}{667}.0.0.1/ refused=400 " + target
        )
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .map(request -> Arguments.of(
                connector, spelled((String) request.get()[0]), request.get()[1], spelled((String) request.get()[2])
            )));
  }

  static Stream<Arguments> spellingsThatNameNoHost() {
    List<List<String>> rows = List.of(
        List.of("denied.example", "denied.example.."),
        List.of("denied.example", "DENIED.example.."),
        List.of("denied.example", "denied.example..."),
        List.of("93.184.215.14", "93.184.215.14.."),
        List.of("192.0.2.1", "192.0.2.1.."),
        List.of("2001:db8::bad", "[2001:db8::bad%1]"),
        List.of("2001:db8::bad", "[2001:db8::bad%en0]"),
        List.of("denied.example", "a..denied.example"),
        List.of("93.184.215.14", "5867362062"),
        List.of("93.184.215.14", "0x15db8d70e"),
        List.of("93.184.215.14", "0x5db8d70e"),
        List.of("93.184.215.12", "93.184.215.014"),
        List.of("93.184.215.14", "93.184.215.14.")
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> rows.stream()
            .map(row -> Arguments.of(connector, row.get(0), row.get(1))));
  }

  static Stream<Arguments> tunnelsNodesFetchOpens() {
    List<List<String>> captured = List.of(
        List.of("c-node.example:443", "c-node.example"),
        List.of("[2001:db8::7]:443", "[2001:db8::7]"),
        List.of("C-Node.Example:443", "c-node.example")
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> captured.stream()
            .map(pair -> Arguments.of(connector, pair.get(0), pair.get(1))));
  }

  static Stream<Arguments> authoritiesTheHostHeaderDisagreesWith() {
    List<String> requests = List.of(
        "CONNECT a.example:443 HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: sub.a.example\r\nConnection: close\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example.\r\nConnection: close\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: b.example:443\r\nConnection: close\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:444\r\nConnection: close\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:80\r\nConnection: close\r\n\r\n",
        "CONNECT [2001:db8::7]:443 HTTP/1.1\r\nHost: [2001:db8::8]\r\nConnection: close\r\n\r\n",
        "CONNECT [2001:db8::8]:9871 HTTP/1.1\r\nHost: 2001:db8::8:443\r\nConnection: close\r\n\r\n",
        "CONNECT [2001:db8::8]:9871 HTTP/1.1\r\nHost: 2001:db8::9:9871\r\nConnection: close\r\n\r\n",
        "CONNECT [2001:db8::8]:9871 HTTP/1.1\r\nHost: 2001:DB8::8:9871\r\nConnection: close\r\n\r\n",
        "CONNECT [2001:DB8::8]:9871 HTTP/1.1\r\nHost: 2001:db8::8:9871\r\nConnection: close\r\n\r\n",
        "CONNECT [2001:db8::8]:9871 HTTP/1.1\r\nHost: 2001:0db8::8:9871\r\nConnection: close\r\n\r\n",
        "CONNECT [2001:db8::8]:09871 HTTP/1.1\r\nHost: 2001:db8::8:9871\r\nConnection: close\r\n\r\n",
        "GET http://[2001:db8::8]:9871/ HTTP/1.1\r\nHost: 2001:db8::8:9871\r\nConnection: close\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nHost: a.example:81\r\nConnection: close\r\n\r\n",
        "GET http://a.example:8080/ HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n",
        "GET ws://a.example:8080/ HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n"
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .map(request -> Arguments.of(connector, request)));
  }

  static Stream<Arguments> targetsTheClientCannotCarry() {
    List<String> requests = List.of(
        "GET http://upstream.example/v1?q=a|b HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n",
        "GET http://upstream.example/v1?q={x} HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n",
        "GET http://upstream.example/v1?q=a\"b HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n",
        "GET http://upstream.example/v1?q=a^b HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n",
        "GET http://upstream.example/v1?q=%zz HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n",
        "GET /v1 HTTP/1.1\r\nHost: allowed.example!x\r\nConnection: close\r\n\r\n",
        "GET http://allowed.example!x/v1 HTTP/1.1\r\nHost: allowed.example!x\r\nConnection: close\r\n\r\n",
        "GET http://a%2eallowed.example/v1 HTTP/1.1\r\nHost: a%2eallowed.example\r\nConnection: close\r\n\r\n",
        "GET /v1 HTTP/1.1\r\nHost: *\r\nConnection: close\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n",
        "GET http:///v1 HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n"
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> requests.stream()
            .map(request -> Arguments.of(connector, request)));
  }

  private RefusedTunnel refusedTunnel(
      ProxyConnector connector,
      List<NetworkRule> rules,
      Path socketDirectory,
      SocketAddressResolver upstreamResolver,
      String request
  ) throws Exception {
    Server server = new Server();
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory, rules, Optional.empty(), diagnostics::add, upstreamResolver, server);
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(request);
      String head = conversation.readHead();
      String rest = conversation.readToEnd();
      long endedAfter = ProxyConnections.millisUntilNoneOpen(server, InputDrain.DRAIN_MILLIS + DRAIN_MARGIN_MILLIS);
      return new RefusedTunnel(head, rest, endedAfter, ProxyConnections.open(server));
    }
  }

  private static void assertEndedThroughTheDrain(RefusedTunnel refused) {
    assertThat(refused.stillOpen())
        .isZero();
    assertThat(refused.endedAfterMillis())
        .isBetween(InputDrain.DRAIN_MILLIS - 200, InputDrain.DRAIN_MILLIS + DRAIN_MARGIN_MILLIS - 1);
  }

  private SandboxProxyServer startedProxy(ProxyConnector connector, List<NetworkRule> rules, Path socketDirectory) {
    return connector.start(socketDirectory, rules, Optional.empty(), diagnostics::add, new SandboxSocketAddressResolver());
  }

  private SandboxProxyServer startedProxy(
      ProxyConnector connector,
      List<NetworkRule> rules,
      Path socketDirectory,
      SocketAddressResolver upstreamResolver
  ) {
    return connector.start(socketDirectory, rules, Optional.empty(), diagnostics::add, upstreamResolver);
  }

  private static ReportingResolver productionResolutionThenNoConnection(List<String> resolved) {
    return ReportedResolver.selectingNothingAfter(new SandboxSocketAddressResolver(), selected -> selected.forEach(
        socket -> resolved.add(socket.getAddress()
            .getHostAddress() + ":" + socket.getPort())));
  }

  private static SocketAddressResolver everyHostOn(int port) {
    return ReportedResolver.answering(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port)));
  }

  private static ReportingResolver recordingAndFailing(List<String> connected) {
    return ReportedResolver.of((host, port, context, promise) -> {
      connected.add(host + ":" + port);
      promise.failed(new UnknownHostException("recorded only"));
    });
  }

  private static NetworkAskHandler recordingAllow(List<String> asked) {
    return request -> {
      asked.add(request.host() + ":" + request.port());
      return CompletableFuture.completedFuture(Decision.ALLOW);
    };
  }

  private static long openDescriptors() throws IOException {
    try (Stream<Path> descriptors = Files.list(Path.of("/dev/fd"))) {
      return descriptors.count();
    }
  }

  private static Set<String> listeningTcpSockets() throws IOException {
    SandboxExecResult listing = TestProcesses.run(List.of(
        "lsof", "-a", "-p", String.valueOf(ProcessHandle.current()
            .pid()), "-iTCP", "-sTCP:LISTEN", "-P", "-n", "-Fn"
    ));
    return listing.output()
        .lines()
        .filter(line -> line.startsWith("n"))
        .collect(Collectors.toSet());
  }

  private List<String> httpLines() {
    return diagnostics.stream()
        .filter(line -> line.startsWith("HTTP "))
        .toList();
  }

  private static Set<String> headerNames(HttpTester.Response response) {
    return response.stream()
        .map(HttpField::getLowerCaseName)
        .collect(Collectors.toSet());
  }

  private static String directExchange(int port, String rawRequest) throws Exception {
    try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
      socket.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
      socket.getOutputStream()
          .write(rawRequest.getBytes(StandardCharsets.US_ASCII));
      return new String(
          socket.getInputStream()
              .readAllBytes(),
          StandardCharsets.ISO_8859_1
      );
    }
  }
}
