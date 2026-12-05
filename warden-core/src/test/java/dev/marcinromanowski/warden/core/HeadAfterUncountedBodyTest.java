package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class HeadAfterUncountedBodyTest {

  private static final long CLOSED_AFTER_THE_CLIENT_MILLIS = 1_000;
  private static final List<NetworkRule> UPLOADS_DENIED = List.of(
      new NetworkRule("uncounted.example", Optional.empty(), Decision.DENY, "the upload before the head"),
      new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "the upload before the head"),
      NetworkRule.allowHost("*", "every other host")
  );
  private static final String UNCOUNTED_CHUNK = "POST http://uncounted.example/ HTTP/1.1\r\nHost: uncounted.example\r\n"
      + "Transfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n";
  private static final Map<String, String> UNCOUNTED_BODIES = Map.of(
      "a chunk size of 16 digits", UNCOUNTED_CHUNK,
      "a Content-Length of 19 digits", "POST http://uncounted.example/ HTTP/1.1\r\nHost: uncounted.example\r\nContent-Length: 0000000000000000000\r\n\r\n"
  );

  @ParameterizedTest(name = "{0} {1} {2}")
  @MethodSource("headsAfteraBodyTheLayerCannotCount")
  void refusesTheHeadAfteraBodyTheLayerCannotCountAndEndsTheConnection(
      ProxyConnector connector,
      String body,
      String head,
      String subject,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    String answers;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, UPLOADS_DENIED, Optional.empty(), diagnostics::add,
            (host, port, context, promise) -> {
              looked.add(host + ":" + port);
              promise.failed(new UnknownHostException("no lookup"));
            }
        )
    ) {
      answers = connector.exchange(
          proxy, socketDirectory, body + head + "GET http://after.example/ HTTP/1.1\r\nHost: after.example\r\n\r\n"
      );
    }

    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly(
            "HTTP POST http://denied.example/ decision=DENY",
            subject + " refused=400 a head after a body the proxy could not count"
        );
    assertThat(answers)
        .startsWith("HTTP/1.1 403 ")
        .contains("HTTP/1.1 400 Bad Request\r\n", "\r\nConnection: close\r\n")
        .endsWith("400 Bad Request\n");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("headsJettyRefusesAfteraBodyTheLayerCannotCount")
  void namesNoTargetForaHeadJettyRefusesAfteraBodyTheLayerCannotCount(
      ProxyConnector connector,
      String head,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, UPLOADS_DENIED, Optional.empty(), diagnostics::add,
            (host, port, context, promise) -> promise.failed(new UnknownHostException("no lookup"))
        )
    ) {
      connector.exchange(proxy, socketDirectory, UNCOUNTED_CHUNK + head + "\r\nConnection: close\r\n\r\n");
    }

    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy ") && !line.contains("uncounted.example"))
        .singleElement()
        .asString()
        .contains(RawRequestHead.NO_TARGET);
  }

  static Stream<Arguments> headsJettyRefusesAfteraBodyTheLayerCannotCount() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
                "GET http://u@[2001:db8::8]:4294967377/x HTTP/1.0",
                "CONNECT [2001:db8::8]:+81 HTTP/1.1\r\nHost: 2001:db8::8:+81",
                "GET http://u:4294967377@a.example:81/x HTTP/1.0",
                "connect a.example:81 HTTP/1.0"
            )
            .map(head -> Arguments.of(connector, head)));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("bodiesTheLayerCannotCount")
  void namesNoTargetAndLooksNothingUpForAnyHeadAfteraBodyTheLayerCannotCount(
      ProxyConnector connector,
      String uncounted,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> looked = new CopyOnWriteArrayList<>();
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> heads = headsOfEveryForm();
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, UPLOADS_DENIED, Optional.empty(), diagnostics::add,
            (host, port, context, promise) -> {
              looked.add(host + ":" + port);
              promise.failed(new UnknownHostException("no lookup"));
            }
        )
    ) {
      for (String head : heads) {
        String wire = UNCOUNTED_BODIES.get(uncounted) + head + "\r\nConnection: close\r\n\r\n";
        connector.exchange(proxy, socketDirectory, wire.getBytes(StandardCharsets.UTF_8));
      }
    }

    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy ") && !line.contains("uncounted.example"))
        .hasSizeGreaterThanOrEqualTo(heads.size())
        .allSatisfy(line -> assertThat(line)
            .contains(RawRequestHead.NO_TARGET));
    assertThat(looked)
        .isEmpty();
  }

  static Stream<Arguments> bodiesTheLayerCannotCount() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> UNCOUNTED_BODIES.keySet()
            .stream()
            .sorted()
            .map(body -> Arguments.of(connector, body)));
  }

  private static List<String> headsOfEveryForm() throws IOException {
    InputStream resource = Preconditions.nonNull(
        HeadAfterUncountedBodyTest.class.getResourceAsStream("heads-after-an-uncounted-body.txt"), "heads"
    );
    try (BufferedReader lines = new BufferedReader(new InputStreamReader(resource, StandardCharsets.UTF_8))) {
      return lines.lines()
          .map(line -> line.replace("\\r", "\r")
              .replace("\\n", "\n")
              .replace("\\t", "\t"))
          .toList();
    }
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("codingsWithEmptyMembers")
  void decidesTheHeadAfteraChunkedBodyWhoseCodingsHoldEmptyMembersAsJettyCountsThatBody(
      ProxyConnector connector,
      String codings,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, UPLOADS_DENIED, Optional.empty(), diagnostics::add,
            (host, port, context, promise) -> promise.failed(new UnknownHostException("no lookup"))
        )
    ) {
      connector.exchange(
          proxy, socketDirectory, "POST http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nTransfer-Encoding: " + codings
              + "\r\n\r\n5\r\nabcde\r\n0\r\n\r\nGET http://after.example:81/y HTTP/1.1\r\nHost: after.example:81\r\nConnection: close\r\n\r\n"
      );
    }

    assertThat(diagnostics)
        .contains("HTTP GET http://after.example:81/y decision=ALLOW")
        .noneMatch(line -> line.contains(RefusalReason.HEAD_NOT_READ));
  }

  static Stream<Arguments> codingsWithEmptyMembers() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of("chunked,", "chunked ,", "chunked,,", "gzip, chunked,", ", chunked")
            .map(codings -> Arguments.of(connector, codings)));
  }

  @ParameterizedTest(name = "{0} {1} {2} {3}")
  @MethodSource("headsWhoseCodingsJettysListReaderRefuses")
  void answersaHeadWhoseCodingsJettysListReaderRefusesWithOne400AndOneLineAndClosesOnceItsClientCloses(
      ProxyConnector connector,
      String codings,
      String method,
      String host,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    Server server = new Server();
    String answers;
    long closedAfterMillis;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
                NetworkRule.allowHost("*", "every other host")), Optional.empty(), diagnostics::add,
            (looked, port, context, promise) -> promise.failed(new UnknownHostException("no lookup")), server
        )
    ) {
      answers = connector.exchange(
          proxy, socketDirectory, method + " http://" + host + "/x HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: " + codings
              + "\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"
      );
      closedAfterMillis = millisUntilClosed(server.getConnectors()[0]);
    }

    assertThat(answers)
        .startsWith("HTTP/1.1 400 ")
        .endsWith("400 Bad Request\n")
        .containsOnlyOnce("HTTP/1.1 ");
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly("HTTP " + method + " http://" + host + "/x refused=400 Bad Request");
    assertThat(closedAfterMillis)
        .isLessThan(CLOSED_AFTER_THE_CLIENT_MILLIS);
  }

  static Stream<Arguments> headsWhoseCodingsJettysListReaderRefuses() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
                List.of("\"chunked", "POST", "allowed.example"),
                List.of("gzip, \"x", "GET", "allowed.example"),
                List.of("\"", "POST", "denied.example"),
                List.of("gzip;q =1, chunked", "POST", "allowed.example"),
                List.of("ch\"unked", "POST", "allowed.example")
            )
            .map(shape -> Arguments.of(connector, shape.get(0), shape.get(1), shape.get(2))));
  }

  private static long millisUntilClosed(Connector listener) throws InterruptedException {
    long started = System.nanoTime();
    while (!listener.getConnectedEndPoints()
        .isEmpty() && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 2 * CLOSED_AFTER_THE_CLIENT_MILLIS) {
      TimeUnit.MILLISECONDS.sleep(10);
    }
    return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
  }

  static Stream<Arguments> headsAfteraBodyTheLayerCannotCount() {
    String request = "POST http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n";
    List<String> bodies = List.of(
        request + "Transfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n",
        request + "Content-Length: 0000000000000000000\r\n\r\n"
    );
    List<List<String>> heads = List.of(
        List.of("GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\n\r\n", "HTTP GET <no target>"),
        List.of("GET http://a.example:4294967377/x HTTP/1.0\r\n\r\n", "HTTP GET <no target>"),
        List.of("GET http://a.example:065535/x HTTP/1.0\r\n\r\n", "HTTP GET <no target>"),
        List.of("GET http://a.example:/x HTTP/1.0\r\n\r\n", "HTTP GET <no target>"),
        List.of("CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n", "CONNECT <no target>"),
        List.of("CONNECT a.example:+81 HTTP/1.0\r\n\r\n", "CONNECT <no target>")
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> bodies.stream()
            .flatMap(body -> heads.stream()
                .map(head -> Arguments.of(connector, body, head.get(0), head.get(1)))));
  }
}
