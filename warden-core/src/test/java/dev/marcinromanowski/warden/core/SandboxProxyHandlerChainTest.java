package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.proxy.ProxyHandler;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.handler.ConnectHandler;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxProxyHandlerChainTest {

  private static final String QUERY_SECRET = "query-secret-7f3a";
  private static final long CONNECT_TIMEOUT_MILLIS = 500L;
  private static final int BACKLOG_ATTEMPTS = 256;
  private static final int FILL_TIMEOUT_MILLIS = 300;
  private static final String REFUSAL_BODY = "host not allowed by sandbox network policy\n";
  private static final ReportingResolver EVERY_HOST_ON_LOOPBACK = ReportedResolver.of((host, port, context, promise) ->
      promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))));

  private static final long LINE_WAIT_SECONDS = 5;
  private static final long LINE_POLL_MILLIS = 5;

  private final List<String> diagnostics = new CopyOnWriteArrayList<>();
  private final List<RecordingUpstream> upstreams = new CopyOnWriteArrayList<>();
  private final List<Server> started = new CopyOnWriteArrayList<>();

  @AfterEach
  void stopServers() throws Exception {
    for (Server server : started) {
      server.stop();
    }
    for (RecordingUpstream upstream : upstreams) {
      upstream.close();
    }
  }

  @Test
  void refusesDeniedPlainRequestWith403() throws Exception {
    LocalConnector client = startProxy(List.of(NetworkRule.denyAll("nothing leaves")));

    HttpTester.Response response = send(
        client,
        "GET http://denied.example/v1/models HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
  }

  @Test
  void refusesDeniedTunnelWith403() throws Exception {
    LocalConnector client = startProxy(List.of(NetworkRule.denyAll("nothing leaves")));

    HttpTester.Response response = send(
        client,
        "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    awaitDiagnostics();
    assertThat(diagnostics)
        .containsExactly("CONNECT denied.example:443 decision=DENY");
  }

  @Test
  void leavesTheQueryStringOutOfTheDiagnosticsLine() throws Exception {
    LocalConnector client = startProxy(List.of(NetworkRule.denyAll("nothing leaves")));

    send(
        client,
        "GET http://denied.example/v1/models?api_key=" + QUERY_SECRET + " HTTP/1.1\r\n"
            + "Host: denied.example\r\nConnection: close\r\n\r\n"
    );

    awaitDiagnostics();
    assertThat(diagnostics)
        .containsExactly("HTTP GET http://denied.example/v1/models decision=DENY");
  }

  @Test
  void answersPlainRefusalWithFixedBodyThatNamesNoPartOfTheRequest() throws Exception {
    LocalConnector client = startProxy(List.of(NetworkRule.denyAll("nothing leaves")));

    HttpTester.Response response = send(
        client,
        "GET http://denied.example/v1/models?api_key=" + QUERY_SECRET + " HTTP/1.1\r\n"
            + "Host: denied.example\r\nConnection: close\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(response.getContent())
        .isEqualTo(REFUSAL_BODY);
  }

  @Test
  void answersTunnelRefusalWithTheSameFixedBody() throws Exception {
    LocalConnector client = startProxy(List.of(NetworkRule.denyAll("nothing leaves")));

    HttpTester.Response response = send(
        client,
        "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(response.getContent())
        .isEqualTo(REFUSAL_BODY);
  }

  @Test
  void answersHostHeaderDisagreeingWithTheTargetWith400BeforeAnyDecision() throws Exception {
    LocalConnector client = startProxy(List.of(NetworkRule.denyAll("nothing leaves")));

    HttpTester.Response disagreeing = send(
        client,
        "GET http://denied.example/v1/models HTTP/1.1\r\nHost: elsewhere.example\r\nConnection: close\r\n\r\n"
    );
    List<String> afterDisagreeing = List.copyOf(diagnostics);
    HttpTester.Response agreeing = send(
        client,
        "GET http://denied.example/v1/models HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
    );

    assertThat(disagreeing.getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(afterDisagreeing)
        .isEmpty();
    assertThat(agreeing.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    awaitDiagnostics();
    assertThat(diagnostics)
        .containsExactly("HTTP GET http://denied.example/v1/models decision=DENY");
  }

  @Test
  void forwardsAnAllowedRequestWithoutAddingHeadersOfItsOwn() throws Exception {
    RecordingUpstream upstream = startUpstream();
    int upstreamPort = upstream.port();
    LocalConnector client = startProxy(
        List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")), EVERY_HOST_ON_LOOPBACK
    );

    HttpTester.Response response = send(
        client,
        "GET http://upstream.example:" + upstreamPort + "/v1/models HTTP/1.1\r\n"
            + "Host: upstream.example:" + upstreamPort + "\r\nAccept: */*\r\nX-Probe: carried\r\n"
            + "Connection: close\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(upstream.headers())
        .singleElement()
        .satisfies(headers -> assertThat(fieldsOf(headers))
            .containsExactlyInAnyOrder("host: upstream.example:" + upstreamPort, "accept: */*", "x-probe: carried"));
  }

  @Test
  void forwardsBodyWithoutAddingContentType() throws Exception {
    RecordingUpstream upstream = startUpstream();
    int upstreamPort = upstream.port();
    LocalConnector client = startProxy(
        List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")), EVERY_HOST_ON_LOOPBACK
    );

    HttpTester.Response response = send(
        client,
        "POST http://upstream.example:" + upstreamPort + "/v1 HTTP/1.1\r\n"
            + "Host: upstream.example:" + upstreamPort + "\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(upstream.bodies())
        .containsExactly("hello");
    assertThat(upstream.headers())
        .singleElement()
        .satisfies(headers -> assertThat(fieldsOf(headers))
            .containsExactlyInAnyOrder("host: upstream.example:" + upstreamPort, "content-length: 5"));
  }

  @Test
  void passesTheClientsOwnUserAgentViaAndForwardedUnchanged() throws Exception {
    RecordingUpstream upstream = startUpstream();
    int upstreamPort = upstream.port();
    LocalConnector client = startProxy(
        List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")), EVERY_HOST_ON_LOOPBACK
    );

    HttpTester.Response response = send(
        client,
        "GET http://upstream.example:" + upstreamPort + "/v1/models HTTP/1.1\r\n"
            + "Host: upstream.example:" + upstreamPort + "\r\n"
            + "User-Agent: probe-client/1\r\nVia: 1.0 client-side\r\nForwarded: for=192.0.2.1\r\n"
            + "Connection: close\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(upstream.headers())
        .singleElement()
        .satisfies(headers -> {
          assertThat(headers.getValuesList(HttpHeader.USER_AGENT))
              .containsExactly("probe-client/1");
          assertThat(headers.getValuesList(HttpHeader.VIA))
              .containsExactly("1.0 client-side");
          assertThat(headers.getValuesList(HttpHeader.FORWARDED))
              .containsExactly("for=192.0.2.1");
        });
  }

  @Test
  void leavesTheViaHostUnresolvedBecauseNoViaHeaderIsSent() throws Exception {
    Server proxy = new Server();
    Handler chain = SandboxProxyServer.handlers(
        proxy, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "proxy-test", diagnostics::add
    );
    proxy.setHandler(chain);
    startWithLocalConnector(proxy);

    assertThat(((Handler.Container) chain).getDescendant(ProxyHandler.class)
        .getViaHost())
        .isEqualTo("unsent");
  }

  @Test
  void theProductionChainRefusesAnAllowedHostThatResolvesToLoopback() throws Exception {
    RecordingUpstream upstream = startUpstream();
    int upstreamPort = upstream.port();
    List<NetworkRule> rules = List.of(NetworkRule.allowHost("localhost", "the recording upstream"));
    LocalConnector production = startProxy(rules);
    LocalConnector overLoopback = startProxy(rules, EVERY_HOST_ON_LOOPBACK);
    String request = "GET http://localhost:" + upstreamPort + "/v1/models HTTP/1.1\r\n"
        + "Host: localhost:" + upstreamPort + "\r\nConnection: close\r\n\r\n";

    HttpTester.Response refused = send(production, request);
    int reachedUpstreamWhenRefused = upstream.headers()
        .size();
    HttpTester.Response forwarded = send(overLoopback, request);

    assertThat(refused.getStatus())
        .isEqualTo(HttpStatus.BAD_GATEWAY_502);
    assertThat(reachedUpstreamWhenRefused)
        .isZero();
    assertThat(forwarded.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(upstream.headers())
        .hasSize(1);
  }

  @ParameterizedTest
  @ValueSource(strings = {"http", "HTTP"})
  void connectsOnlyToThePortTheDecisionWasMadeOn(String scheme) throws Exception {
    List<String> resolved = new CopyOnWriteArrayList<>();
    LocalConnector client = startProxy(
        List.of(NetworkRule.allowHost("upstream.example", 80, "plain port only"), NetworkRule.denyAll("nothing else")),
        recordingAndFailing(resolved)
    );

    send(client, "GET " + scheme + "://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n");

    assertThat(resolved)
        .containsExactly("upstream.example:80");
  }

  @ParameterizedTest
  @CsvSource({"http, 80", "HTTP, 80"})
  void appliesPortScopedDenyAheadOfHostWideAllowOnTheSchemesDefaultPort(String scheme, int defaultPort)
      throws Exception {
    List<String> resolved = new CopyOnWriteArrayList<>();
    LocalConnector client = startProxy(
        List.of(
            new NetworkRule("upstream.example", Optional.of(defaultPort), Decision.DENY, "the default port"),
            NetworkRule.allowHost("upstream.example", "every other port")
        ),
        recordingAndFailing(resolved)
    );

    HttpTester.Response response = send(
        client,
        "GET " + scheme + "://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(resolved)
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"https", "HTTPS", "ws", "WS", "wss", "ftp", "gopher", "file"})
  void refusesSchemeTheForwardPathCannotCarryBeforeAnyDecision(String scheme) throws Exception {
    List<String> resolved = new CopyOnWriteArrayList<>();
    LocalConnector client = startProxy(List.of(NetworkRule.allowHost("*", "every host")), recordingAndFailing(resolved));

    HttpTester.Response response = send(
        client,
        "GET " + scheme + "://upstream.example/v1 HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(response.getContent())
        .isEqualTo(REFUSAL_BODY);
    awaitDiagnostics();
    assertThat(diagnostics)
        .containsExactly(
            "HTTP GET " + scheme.toLowerCase(Locale.ROOT) + "://upstream.example/v1 refused=403 the forward path carries http alone"
        );
    assertThat(resolved)
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"http", "HTTP"})
  void carriesEachSchemeTheForwardPathAcceptsToTheUpstream(String scheme) throws Exception {
    RecordingUpstream upstream = startUpstream();
    LocalConnector client = startProxy(
        List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")), EVERY_HOST_ON_LOOPBACK
    );

    HttpTester.Response response = send(
        client,
        "GET " + scheme + "://upstream.example:" + upstream.port() + "/v1 HTTP/1.1\r\n"
            + "Host: upstream.example:" + upstream.port() + "\r\nConnection: close\r\n\r\n"
    );

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(upstream.headers())
        .singleElement()
        .satisfies(headers -> assertThat(headers.get(HttpHeader.HOST))
            .isEqualTo("upstream.example:" + upstream.port()));
  }

  @Timeout(20)
  @Test
  void answersTunnelWhoseConnectTimesOutWith504() throws Exception {
    List<Socket> backlog = new ArrayList<>();
    try (ServerSocket unanswered = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      fillBacklog(unanswered, backlog);
      Server proxy = new Server();
      Handler chain = SandboxProxyServer.handlers(
          proxy,
          List.of(NetworkRule.allowHost("upstream.example", "never answers")),
          Optional.empty(),
          "proxy-test",
          diagnostics::add,
          ReportedResolver.answering(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), unanswered.getLocalPort())))
      );
      Handler.Container container = (Handler.Container) chain;
      ConnectHandler connectHandler = container.getDescendant(ConnectHandler.class);
      connectHandler.setConnectTimeout(CONNECT_TIMEOUT_MILLIS);
      proxy.setHandler(chain);
      LocalConnector client = startWithLocalConnector(proxy);

      HttpTester.Response tunnel = HttpTester.parseResponse(client.getResponse(
          "CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n", 10, TimeUnit.SECONDS
      ));

      assertThat(tunnel.getStatus())
          .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    } finally {
      for (Socket filler : backlog) {
        filler.close();
      }
    }
  }

  private static void fillBacklog(ServerSocket listener, List<Socket> backlog) throws IOException {
    for (int attempt = 0; attempt < BACKLOG_ATTEMPTS; attempt++) {
      Socket filler = new Socket();
      try {
        filler.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), listener.getLocalPort()), FILL_TIMEOUT_MILLIS);
        backlog.add(filler);
      } catch (SocketTimeoutException full) {
        filler.close();
        return;
      }
    }
    throw new IllegalStateException("The listener's backlog never filled");
  }

  private static SocketAddressResolver recordingAndFailing(List<String> resolved) {
    return (host, port, context, promise) -> {
      resolved.add(host + ":" + port);
      promise.failed(new UnknownHostException("recorded only"));
    };
  }

  @Test
  void answersaHostPortItCannotReadWithJettysOwn400BeforeAnyHandlerRuns() throws Exception {
    List<String> handled = new CopyOnWriteArrayList<>();

    HttpTester.Response answer = answerRecordingHandlers(
        "GET http://allowed.example:99999/x HTTP/1.1\r\nHost: allowed.example:99999\r\nConnection: close\r\n\r\n", handled);

    assertThat(answer.getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(handled)
        .isEmpty();
  }

  @Test
  void answersaHostHeaderThatNamesAnotherHostWithItsOwn400AfterTheHandlerChainRan() throws Exception {
    List<String> handled = new CopyOnWriteArrayList<>();

    HttpTester.Response answer = answerRecordingHandlers(
        "GET http://allowed.example/x HTTP/1.1\r\nHost: other.example\r\nConnection: close\r\n\r\n", handled);

    assertThat(answer.getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(handled)
        .containsExactly("GET http://allowed.example/x");
  }

  private HttpTester.Response answerRecordingHandlers(String request, List<String> handled) throws Exception {
    Server proxy = new Server();
    Handler chain = SandboxProxyServer.handlers(proxy, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(),
        "proxy-test", diagnostics::add, EVERY_HOST_ON_LOOPBACK);
    proxy.setHandler(new Handler.Wrapper(chain) {
      @Override
      public boolean handle(Request request, Response response, Callback callback) throws Exception {
        handled.add(request.getMethod() + " " + request.getHttpURI());
        return super.handle(request, response, callback);
      }
    });
    LocalConnector client = startWithLocalConnector(proxy);
    return HttpTester.parseResponse(client.getResponse(request));
  }

  private LocalConnector startProxy(List<NetworkRule> rules) throws Exception {
    Server proxy = new Server();
    proxy.setHandler(SandboxProxyServer.handlers(proxy, rules, Optional.empty(), "proxy-test", diagnostics::add));
    return startWithLocalConnector(proxy);
  }

  private LocalConnector startProxy(List<NetworkRule> rules, SocketAddressResolver upstreamResolver)
      throws Exception {
    Server proxy = new Server();
    proxy.setHandler(
        SandboxProxyServer.handlers(proxy, rules, Optional.empty(), "proxy-test", diagnostics::add, ReportedResolver.of(upstreamResolver))
    );
    return startWithLocalConnector(proxy);
  }

  private LocalConnector startWithLocalConnector(Server proxy) throws Exception {
    LocalConnector client = new LocalConnector(proxy, SandboxProxyServer.connectionFactory());
    proxy.addConnector(client);
    started.add(proxy);
    proxy.start();
    return client;
  }

  private RecordingUpstream startUpstream() throws Exception {
    RecordingUpstream upstream = RecordingUpstream.start();
    upstreams.add(upstream);
    return upstream;
  }

  private static List<String> fieldsOf(HttpFields headers) {
    return headers.stream()
        .map(field -> field.getLowerCaseName() + ": " + field.getValue())
        .toList();
  }

  private void awaitDiagnostics() throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(LINE_WAIT_SECONDS);
    while (diagnostics.isEmpty() && System.nanoTime() < deadline) {
      Thread.sleep(LINE_POLL_MILLIS);
    }
  }

  private static HttpTester.Response send(LocalConnector client, String rawRequest) throws Exception {
    return HttpTester.parseResponse(client.getResponse(rawRequest));
  }
}
