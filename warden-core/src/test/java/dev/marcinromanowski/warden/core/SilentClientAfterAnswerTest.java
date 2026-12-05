package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

class SilentClientAfterAnswerTest {

  private static final long TIME_BOUND_MILLIS = InputDrain.DRAIN_MILLIS;
  private static final long MARGIN_MILLIS = 2_000;
  private static final int OVERSIZED = 20_000;
  private static final long LATE_READ_DELAY_MILLIS = 300;
  private static final long SCALED_IDLE_TIMEOUT_MILLIS = 4_000;
  private static final long IDLE_END_HEADROOM_MILLIS = 1_000;
  private static final long TIMER_ROUNDING_MILLIS = 10;
  private static final long SHORT_IDLE_TIMEOUT_MILLIS = 1_000;
  private static final List<NetworkRule> RULES = List.of(
      new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"), NetworkRule.allowHost("*", "every other host")
  );
  private static final ReportingResolver NO_LOOKUP = ReportedResolver.of((host, port, context, promise) -> promise.failed(
      new UnknownHostException("no lookup")
  ));
  private static final String DENIED_KEEP_ALIVE = "GET http://denied.example/x HTTP/1.1\r\nHost: denied.example\r\n\r\n";
  private static final List<String> REFUSED_ON_THE_READING_THREAD = List.of(
      "GET http://allowed.example:99999/x HTTP/1.0\r\n\r\n",
      "GET http://127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1:9\r\nConnection: close\r\n\r\n",
      "GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n",
      "GET ftp://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n",
      "GET http://a!b.example/x HTTP/1.0\r\n\r\n",
      "CONNECT allowed.example HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
      "CONNECT allowed.example:+81 HTTP/1.1\r\nHost: allowed.example:+81\r\n\r\n",
      "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"
  );
  private static final List<String> ANSWERS_THAT_SHUT_THE_OUTPUT = Stream.concat(Stream.of(
      "GET http://denied.example/x HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n",
      "GET http://allowed.example/x HTTP/1.0\r\n\r\n",
      "POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello",
      "POST http://denied.example/x HTTP/1.1\r\nHost: denied.example\r\nContent-Length: 100000\r\n\r\nhello",
      "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n",
      "GET http://allowed.example/x HTTP/9.9\r\n\r\n",
      "GET http://allowed.example:99999/x HTTP/1.1\r\nHost: allowed.example:99999\r\nConnection: close\r\n\r\n",
      "GET http://allowed.example/" + "a".repeat(OVERSIZED) + " HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
      "GET http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nX-Large: " + "a".repeat(OVERSIZED) + "\r\n\r\n",
      "POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n",
      "POST http://denied.example/x HTTP/1.1\r\nHost: denied.example\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n",
      "GET http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n5 x\r\nhello\r\n0\r\n\r\n",
      "POST http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nTransfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n"
          + "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
      "POST http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nTransfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n"
          + "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"
  ), REFUSED_ON_THE_READING_THREAD.stream())
      .toList();

  static Stream<Arguments> answersThatShutTheOutput() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> ANSWERS_THAT_SHUT_THE_OUTPUT.stream()
            .map(request -> Arguments.of(connector, request)));
  }

  static Stream<Arguments> refusalsAfteraDeniedKeepAliveAnswer() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> REFUSED_ON_THE_READING_THREAD.stream()
            .map(request -> Arguments.of(connector, DENIED_KEEP_ALIVE + request)));
  }

  @ParameterizedTest(name = "{0} [{index}]")
  @MethodSource("answersThatShutTheOutput")
  void endsaClientThatStaysSilentAfterAnAnswerThatShutTheOutputAtTheTimeBound(ProxyConnector connector, String request,
      @TempDir Path socketDirectory) throws Exception {
    assertEndedAtTheTimeBound(connector, request, socketDirectory);
  }

  @ParameterizedTest(name = "{0} [{index}]")
  @MethodSource("refusalsAfteraDeniedKeepAliveAnswer")
  void endsaClientThatStaysSilentAfteraRefusalPipelinedBehindaDeniedKeepAliveAnswerAtTheTimeBound(ProxyConnector connector,
      String request, @TempDir Path socketDirectory) throws Exception {
    assertEndedAtTheTimeBound(connector, request, socketDirectory);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void holdsAnIdleKeepAliveConnectionThatGotNoClosingAnswerForTwoExpiriesOfTheIdleTimeoutAndTheDrain(ProxyConnector connector,
      @TempDir Path socketDirectory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    Server server = new Server();
    int openPastTheBound;
    long idleTimeout;
    long endedAtTheScaledIdleTimeout;
    try (SandboxProxyServer proxy = connector.start(socketDirectory, RULES, Optional.empty(), lines::add, NO_LOOKUP, server)) {
      AbstractConnector listener = (AbstractConnector) server.getConnectors()[0];
      idleTimeout = listener.getIdleTimeout();
      try (ProxyConversation idle = connector.open(proxy, socketDirectory)) {
        idle.send(DENIED_KEEP_ALIVE);
        idle.readHead();
        ProxyConnections.millisUntilNoneOpen(server, TIME_BOUND_MILLIS + MARGIN_MILLIS);
        openPastTheBound = ProxyConnections.open(server);
      }
      ProxyConnections.millisUntilNoneOpen(server, TIME_BOUND_MILLIS);
      listener.setIdleTimeout(SCALED_IDLE_TIMEOUT_MILLIS);
      try (ProxyConversation idle = connector.open(proxy, socketDirectory)) {
        long sent = System.nanoTime();
        idle.send(DENIED_KEEP_ALIVE);
        idle.readHead();
        endedAtTheScaledIdleTimeout = ProxyConnections.millisUntilNoneOpenSince(sent, server, 4 * SCALED_IDLE_TIMEOUT_MILLIS);
      }
    }
    System.out.println("[silent client] " + connector + " idle keep-alive open past the bound=" + openPastTheBound + " ended at a "
        + SCALED_IDLE_TIMEOUT_MILLIS + " ms idle timeout after " + endedAtTheScaledIdleTimeout + " ms proxy lines=" + lines);

    assertThat(idleTimeout)
        .isEqualTo(300_000);
    assertThat(openPastTheBound)
        .isOne();
    assertThat(endedAtTheScaledIdleTimeout)
        .isBetween(2 * SCALED_IDLE_TIMEOUT_MILLIS + InputDrain.DRAIN_MILLIS - TIMER_ROUNDING_MILLIS,
            2 * SCALED_IDLE_TIMEOUT_MILLIS + InputDrain.DRAIN_MILLIS + IDLE_END_HEADROOM_MILLIS);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void endsTheDrainOfanIdleKeepAliveConnectionAtAnIdleTimeoutShorterThanTheTimeBound(ProxyConnector connector,
      @TempDir Path socketDirectory) throws Exception {
    Server server = new Server();
    Optional<DrainEnd> endedBy;
    try (SandboxProxyServer proxy = connector.start(socketDirectory, RULES, Optional.empty(), NoOp::ignore, NO_LOOKUP, server)) {
      AbstractConnector listener = (AbstractConnector) server.getConnectors()[0];
      listener.setIdleTimeout(SHORT_IDLE_TIMEOUT_MILLIS);
      try (ProxyConversation idle = connector.open(proxy, socketDirectory)) {
        idle.send(DENIED_KEEP_ALIVE);
        idle.readHead();
        Utf8HostEndPoint proxySide = ProxyConnections.proxySide(server);
        ProxyConnections.millisUntilNoneOpen(server, 4 * SHORT_IDLE_TIMEOUT_MILLIS + TIME_BOUND_MILLIS);
        endedBy = Optional.ofNullable(proxySide.draining())
            .flatMap(InputDrain::endedBy);
      }
    }

    assertThat(endedBy)
        .contains(DrainEnd.IDLE_TIMEOUT);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void holdsNoConnectionPastTheTimeBoundBeforeaLateWrite(ProxyConnector connector,
      @TempDir Path socketDirectory) throws Exception {
    Server server = new Server();
    int openBeforeTheLateWrite;
    String late;
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory, RULES, Optional.empty(), NoOp::ignore, NO_LOOKUP, server);
        ProxyConversation client = connector.open(proxy, socketDirectory)
    ) {
      client.send(REFUSED_ON_THE_READING_THREAD.getFirst());
      client.readToEnd();
      Thread.sleep(TIME_BOUND_MILLIS + 1_000);
      openBeforeTheLateWrite = ProxyConnections.open(server);
      late = lateWriteAndRead(client);
    }
    System.out.println("[silent client] " + connector + " late writer on " + System.getProperty("os.name") + ": proxy connections "
        + openBeforeTheLateWrite + " before the late write, then " + late);

    assertThat(openBeforeTheLateWrite)
        .isZero();
  }

  private static String lateWriteAndRead(ProxyConversation client) {
    String wrote;
    try {
      client.send("GET http://denied.example/y HTTP/1.1\r\nHost: denied.example\r\n\r\n");
      wrote = "write ok";
      Thread.sleep(LATE_READ_DELAY_MILLIS);
    } catch (IOException failed) {
      wrote = "write " + failed;
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      wrote = "interrupted";
    }
    String read;
    try {
      int next = client.input()
          .read();
      read = next < 0 ? "read end" : "read a byte";
    } catch (IOException failed) {
      read = "read " + failed;
    }
    return wrote + ", " + read;
  }

  private static void assertEndedAtTheTimeBound(ProxyConnector connector, String request, Path socketDirectory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    Server server = new Server();
    String read;
    long endedAfter;
    int open;
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory, RULES, Optional.empty(), lines::add, NO_LOOKUP, server);
        ProxyConversation client = connector.open(proxy, socketDirectory)
    ) {
      client.send(request);
      read = client.readToEnd();
      endedAfter = ProxyConnections.millisUntilNoneOpen(server, TIME_BOUND_MILLIS + MARGIN_MILLIS);
      open = ProxyConnections.open(server);
    }
    List<String> answers = read.lines()
        .filter(line -> line.startsWith("HTTP/") || line.regionMatches(true, 0, "Connection:", 0, "Connection:".length()))
        .toList();
    System.out.println("[silent client] " + connector + " " + request.lines()
        .findFirst()
        .map(line -> line.length() > 80 ? line.substring(0, 80) + "..." : line)
        .orElse("") + " answers=" + answers + " proxy lines=" + lines + " " + (open == 0 ? "the proxy ended the connection after "
        + endedAfter + " ms" : "still open after " + endedAfter + " ms"));

    assertThat(open)
        .isZero();
    assertThat(endedAfter)
        .isBetween(TIME_BOUND_MILLIS - 200, TIME_BOUND_MILLIS + MARGIN_MILLIS - 1);
  }
}
