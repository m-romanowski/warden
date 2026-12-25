package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.io.SocketChannelEndPoint;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.handler.ErrorHandler;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxProxyWrittenAnswerTest {

  private static final int ROUNDS_RACING_THE_CLOSE = 300;
  private static final int ROUNDS_CLOSING_AT_ONCE = 100;
  private static final int PIPELINED_HEADS = 120;
  private static final long EVENT_MILLIS = 15;
  private static final long REACHED_SECONDS = 5;
  private static final long FORCED_ORDER_MILLIS = 2_000;
  private static final int UPLOAD_PARTS = 100;
  private static final int UPLOAD_PART_BYTES = 4000;
  private static final int CLIENT_READ_MILLIS = 8000;
  private static final long READER_JOIN_MILLIS = 10_000;
  private static final Pattern STATUS = Pattern.compile("^HTTP/1\\.[01] (\\d{3})");
  private static final Pattern CLIENTS_SIDE = Pattern.compile(
      ".* (" + Pattern.quote(RefusalReason.CLIENTS_CONNECTION) + "|" + Pattern.quote(RefusalReason.CLIENTS_REQUEST) + ")"
  );
  private static final Pattern CONTENT_LENGTH = Pattern.compile("(?im)^Content-Length: *(\\d+)$");
  private static final Pattern ANY_STATUS = Pattern.compile("HTTP/1\\.[01] (\\d{3})");
  private static final long UPLOAD_DECLARED_BYTES = 8_000_000;
  private static final long LEAVE_AFTER_MILLIS = 1000;
  private static final long WATCH_MILLIS = 14_000;
  private static final long ORIGIN_WAIT_MILLIS = 5000;
  private static final long LARGE_UPLOAD_BYTES = 8L * 1024 * 1024;
  private static final long LARGE_UPLOAD_LEAVE_MILLIS = 3000;
  private static final long IDLE_TIMEOUT_WATCH_MILLIS = 45_000;
  private static final long SETTLE_MILLIS = 300;
  private static final long RESET_SEEN_MILLIS = 10_000;
  private static final ReportingResolver EVERY_HOST_REFUSED = ReportedResolver.of((host, port, context, promise) -> promise.failed(
      new UnknownHostException(host)
  ));
  private static final long POLL_MILLIS = 20;
  private static final int RESETS_AT_ONCE = 40;
  private static final int LONG_FIELD_BYTES = 70_000;
  private static final int BODY_PART_BYTES = 16_384;
  private static final String TUNNEL_BYTES = "<tunnel bytes>";
  private static final int TUNNEL_BYTE_COUNT = 1_000_000;
  private static final int TUNNEL_ANSWER_BYTES = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".length();
  private static final int UPLOAD_BYTE_COUNT = 1_000_000;
  private static final int STALLED_UPLOAD_RUNS = 10;
  private static final int STALLED_UPLOAD_BYTES = 16 * 1024 * 1024;
  private static final long STALL_MILLIS = 300;
  private static final long STALL_DEADLINE_MILLIS = 20_000;
  private static final int ANSWERED_THEN_RESET_UPLOAD_BYTES = 256 * 1024;
  private static final int NO_ANSWER_HEAD_RUNS = 20;
  private static final int KEPT_ALIVE_RUNS = 150;
  private static final long DETERMINISTIC_CELL_BUDGET_MILLIS = 60_000;
  private static final ClientUpload COUNTED_UPLOAD = new ClientUpload(
      false, ANSWERED_THEN_RESET_UPLOAD_BYTES, KEPT_ALIVE_RUNS, DETERMINISTIC_CELL_BUDGET_MILLIS
  );
  private static final ClientUpload CHUNKED_UPLOAD = new ClientUpload(
      true, ANSWERED_THEN_RESET_UPLOAD_BYTES, KEPT_ALIVE_RUNS, DETERMINISTIC_CELL_BUDGET_MILLIS
  );
  private static final int HELD_UPLOAD_ATTEMPTS = 20;
  private static final String COUNTED_BODY = "Content-Length: 5\r\n\r\nabcde";
  private static final String CHUNKED_BODY = "Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n";
  private static final Pattern CONNECTION_CLOSE = Pattern.compile("(?im)^Connection: *close\\r?$");
  private static final ScheduledExecutorService LATER = Executors.newScheduledThreadPool(4, runnable -> Thread.ofPlatform()
      .daemon()
      .unstarted(runnable));

  @AfterAll
  static void stopTheTimers() {
    LATER.shutdownNow();
  }

  @ParameterizedTest
  @EnumSource(ExchangeRacingTheClose.class)
  @Timeout(600)
  void namesOnlyWhatItWroteToTheClientWhenItClosesDuringAnExchange(ExchangeRacingTheClose kind) throws Exception {
    List<String> disagreements = new ArrayList<>();
    for (int round = 0; round < ROUNDS_RACING_THE_CLOSE; round++) {
      long closeAfter = ThreadLocalRandom.current()
          .nextLong(0, 2 * EVENT_MILLIS + 1);
      List<String> diagnostics = new CopyOnWriteArrayList<>();
      String got = racedRound(kind, diagnostics, closeAfter);
      List<String> lines = diagnostics.stream()
          .filter(line -> !line.startsWith("proxy "))
          .toList();
      disagreement(kind, got, lines)
          .ifPresent(problem -> disagreements.add("close+" + closeAfter + "ms " + problem));
    }

    assertThat(disagreements)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "two Host fields | GET http://bad.example/ HTTP/1.1\\r\\nHost: bad.example\\r\\nHost: x.example\\r\\n\\r\\n"
          + " | HTTP GET http://bad.example/",
      "a port Jetty cannot read | GET http://bad.example:99999/ HTTP/1.1\\r\\nHost: bad.example:99999\\r\\n\\r\\n"
          + " | HTTP GET http://bad.example:99999/"
  })
  @Timeout(30)
  void namesTheProxysOwnEndForaRefusalJettyEndsTheConnectionBeforeWritingWhileTheClientStillReads(
      String name,
      String refused,
      String subject
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    StringBuilder pipelined = new StringBuilder();
    for (int head = 0; head < PIPELINED_HEADS; head++) {
      pipelined.append("GET http://allowed.example/a")
          .append(head)
          .append(" HTTP/1.1\r\nHost: allowed.example\r\n\r\n");
    }
    pipelined.append(refused.replace("\\r\\n", "\r\n"));
    for (int head = 0; head < PIPELINED_HEADS; head++) {
      pipelined.append("GET http://later.example/z")
          .append(head)
          .append(" HTTP/1.1\r\nHost: later.example\r\n\r\n");
    }
    try (
        PathOrigin origin = PathOrigin.start();
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            null, rulesDenyingOneHost(), Optional.empty(), diagnostics::add, origin.resolver()
        );
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      client.getOutputStream()
          .write(pipelined.toString()
              .getBytes(StandardCharsets.ISO_8859_1));
      String got = new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
      awaitLines(diagnostics, SETTLE_MILLIS);

      List<String> statuses = finalStatuses(got);
      boolean answered = statuses.size() > PIPELINED_HEADS;

      assertThat(statuses.subList(0, PIPELINED_HEADS))
          .containsOnly("200");
      assertThat(statuses.subList(PIPELINED_HEADS, statuses.size()))
          .isEqualTo(answered ? List.of("400") : List.of());
      assertThat(diagnostics)
          .filteredOn(WrittenLine::terminal)
          .singleElement()
          .asString()
          .startsWith(subject + (answered ? " refused=400 " : " " + RefusalReason.WITHOUT_ANSWER + " " + RefusalReason.PROXY_ENDED));
    }
  }

  @Test
  @Timeout(120)
  void writesOneLineForEveryUploadInFlightWhenItClosesAtOnce() throws Exception {
    List<String> unlined = new ArrayList<>();
    for (int round = 0; round < ROUNDS_CLOSING_AT_ONCE; round++) {
      List<String> diagnostics = new CopyOnWriteArrayList<>();
      racedRound(ExchangeRacingTheClose.UPLOAD_FORWARD, diagnostics, 0);
      if (diagnostics.stream()
          .noneMatch(WrittenLine::terminal)) {
        unlined.add("round " + round + " " + diagnostics);
      }
    }

    assertThat(unlined)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a port Jetty cannot read | GET http://bad.example:99999/ HTTP/1.1\\r\\nHost: bad.example:99999\\r\\n\\r\\n"
          + " | HTTP GET http://bad.example:99999/",
      "an asterisk Jetty reads with the proxy's own address | GET * HTTP/1.0\\r\\n\\r\\n | HTTP GET *",
      "a host that is no UTF-8 | GET http://{ff}bad.example/ HTTP/1.1\\r\\nHost: {ff}bad.example\\r\\n\\r\\n"
          + " | HTTP GET http://\\xffbad.example/"
  })
  @Timeout(30)
  void answersNothingForaHeadJettyRefusesOnceTheProxyIsClosingAndNamesItAsTheErrorHandlerReadsIt(
      String name,
      String refused,
      String subject
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server, SandboxProxyServer.connectionFactory());
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.setErrorHandler(new SandboxErrorHandler(new ExchangeLines(diagnostics::add, () -> OptionalLong.of(EventOrder.next()))));
    server.setHandler(SandboxProxyServer.handlers(server, rulesDenyingOneHost(), Optional.empty(), "closing", diagnostics::add));
    server.start();
    String got;
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), connector.getLocalPort())) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      client.getOutputStream()
          .write(refused.replace("\\r\\n", "\r\n")
              .replace("{ff}", Character.toString(0xff))
              .getBytes(StandardCharsets.ISO_8859_1));
      got = new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
    } finally {
      server.stop();
    }

    assertThat(got)
        .isEmpty();
    assertThat(diagnostics)
        .containsExactly(subject + " " + RefusalReason.WITHOUT_ANSWER + " the sandbox proxy closed");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "two Host fields | GET http://bad.example/ HTTP/1.1\\r\\nHost: bad.example\\r\\nHost: x.example\\r\\n\\r\\n"
          + " | HTTP GET http://bad.example/",
      "a port Jetty cannot read | GET http://bad.example:99999/ HTTP/1.1\\r\\nHost: bad.example:99999\\r\\n\\r\\n"
          + " | HTTP GET http://bad.example:99999/"
  })
  @Timeout(30)
  void namesTheProxysOwnEndForaRefusalJettyDroppedThoughItsErrorHandlerRunsOnlyOnceTheCloseBegan(
      String name,
      String refused,
      String subject
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    AtomicReference<OptionalLong> closing = new AtomicReference<>(OptionalLong.empty());
    CountDownLatch closeBegan = new CountDownLatch(1);
    SandboxErrorHandler errors = new SandboxErrorHandler(new ExchangeLines(diagnostics::add, closing::get));
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server, SandboxProxyServer.connectionFactory());
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.setErrorHandler((Request.Handler) (request, response, callback) -> {
      closeBegan.await();
      return errors.handle(request, response, callback);
    });
    server.setHandler(SandboxProxyServer.handlers(server, rulesDenyingOneHost(), Optional.empty(), "dropped", diagnostics::add));
    StringBuilder pipelined = new StringBuilder();
    for (int head = 0; head < PIPELINED_HEADS; head++) {
      pipelined.append("GET http://denied.example/a")
          .append(head)
          .append(" HTTP/1.1\r\nHost: denied.example\r\n\r\n");
    }
    pipelined.append(refused.replace("\\r\\n", "\r\n"));
    for (int head = 0; head < PIPELINED_HEADS; head++) {
      pipelined.append("GET http://denied.example/z")
          .append(head)
          .append(" HTTP/1.1\r\nHost: denied.example\r\n\r\n");
    }
    server.start();
    String got;
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), connector.getLocalPort())) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      client.getOutputStream()
          .write(pipelined.toString()
              .getBytes(StandardCharsets.ISO_8859_1));
      got = new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
      closing.set(OptionalLong.of(EventOrder.next()));
      closeBegan.countDown();
      awaitLines(diagnostics, SETTLE_MILLIS);
    } finally {
      closeBegan.countDown();
      server.stop();
    }

    assertThat(finalStatuses(got))
        .hasSize(PIPELINED_HEADS)
        .containsOnly("403");
    assertThat(diagnostics)
        .filteredOn(line -> line.startsWith(subject))
        .containsExactly(subject + " " + RefusalReason.WITHOUT_ANSWER + " " + RefusalReason.PROXY_ENDED);
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a head Jetty refuses | GET http://bad.example:99999/ HTTP/1.1\\r\\nHost: bad.example:99999\\r\\n\\r\\n"
          + " | HTTP GET http://bad.example:99999/",
      "a request the rules allow | GET http://late.example/ HTTP/1.1\\r\\nHost: late.example\\r\\n\\r\\n"
          + " | HTTP GET http://late.example/",
      "a tunnel the rules allow | CONNECT late.example:443 HTTP/1.1\\r\\nHost: late.example:443\\r\\n\\r\\n"
          + " | CONNECT late.example:443"
  })
  @Timeout(30)
  void acceptsaConnectionWhileTheRealProxyIsClosingAndAnswersItNothingWithOneClosedLine(String name, String head, String subject)
      throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    CountDownLatch looking = new CountDownLatch(1);
    CountDownLatch closeBegan = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch never = new CountDownLatch(1);
    SocketAddressResolver holding = (host, port, context, promise) -> {
      looking.countDown();
      try {
        never.await();
      } catch (InterruptedException closing) {
        closeBegan.countDown();
      }
      awaitUninterruptibly(release);
      promise.failed(new UnknownHostException(host));
    };
    SandboxProxyServer proxy = ProxyConnector.TCP.start(
        null, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add, holding
    );
    Thread closer = null;
    String got;
    try (Socket held = new Socket(InetAddress.getLoopbackAddress(), proxy.port())) {
      held.getOutputStream()
          .write("GET http://held.example/ HTTP/1.1\r\nHost: held.example\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
      looking.await();
      closer = Thread.ofPlatform()
          .start(proxy::close);
      closeBegan.await();
      try (Socket refused = new Socket(InetAddress.getLoopbackAddress(), proxy.port())) {
        refused.setSoTimeout(CLIENT_READ_MILLIS);
        refused.getOutputStream()
            .write(head.replace("\\r\\n", "\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        got = new String(refused.getInputStream()
            .readAllBytes(), StandardCharsets.ISO_8859_1);
      }
    } finally {
      release.countDown();
      if (closer != null) {
        closer.join();
      } else {
        proxy.close();
      }
    }

    assertThat(got)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> line.startsWith(subject))
        .containsExactly(subject + " " + RefusalReason.WITHOUT_ANSWER + " the sandbox proxy closed");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "two Host fields | GET http://bad.example/ HTTP/1.1\\r\\nHost: bad.example\\r\\nHost: x.example\\r\\n\\r\\n",
      "a port Jetty cannot read | GET http://bad.example:99999/ HTTP/1.1\\r\\nHost: bad.example:99999\\r\\n\\r\\n"
  })
  @Timeout(30)
  void plainJettyEndsTheConnectionBeforeItsOwnRefusalPageBehindPipelinedHeads(String name, String refused) throws Exception {
    CountDownLatch clientReadTheEnd = new CountDownLatch(1);
    ErrorHandler jettys = new ErrorHandler();
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.setErrorHandler((Request.Handler) (request, response, callback) -> {
      clientReadTheEnd.await();
      return jettys.handle(request, response, callback);
    });
    server.setHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) {
        Content.Sink.write(response, true, "ok", callback);
        return true;
      }
    });
    StringBuilder pipelined = new StringBuilder();
    for (int head = 0; head < PIPELINED_HEADS; head++) {
      pipelined.append("GET http://allowed.example/a")
          .append(head)
          .append(" HTTP/1.1\r\nHost: allowed.example\r\n\r\n");
    }
    pipelined.append(refused.replace("\\r\\n", "\r\n"));
    for (int head = 0; head < PIPELINED_HEADS; head++) {
      pipelined.append("GET http://allowed.example/z")
          .append(head)
          .append(" HTTP/1.1\r\nHost: allowed.example\r\n\r\n");
    }
    server.start();
    String got;
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), connector.getLocalPort())) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      client.getOutputStream()
          .write(pipelined.toString()
              .getBytes(StandardCharsets.ISO_8859_1));
      got = new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
    } finally {
      clientReadTheEnd.countDown();
      server.stop();
    }

    assertThat(finalStatuses(got))
        .hasSize(PIPELINED_HEADS)
        .containsOnly("200");
  }

  @ParameterizedTest(name = "{0} then {1}")
  @CsvSource(delimiter = '|', value = {
      "nothing | RST | ",
      "nothing | FIN | ",
      "part of a request line | RST | HTTP <no target>",
      "part of a request line | FIN | HTTP <no target>",
      "a request line and part of a field | RST | HTTP GET http://allowed.example/x",
      "a request line and part of a field | FIN | HTTP GET http://allowed.example/x",
      "part of a request line with a port too large for an int | RST | HTTP <no target>",
      "part of a request line with a port too large for an int | FIN | HTTP <no target>",
      "a request line with a port too large for an int and part of a field | RST | HTTP GET http://allowed.example:4294967377/x",
      "a request line with a port too large for an int and part of a field | FIN | HTTP GET http://allowed.example:4294967377/x"
  })
  @Timeout(30)
  void writesOneLineForaConnectionEndedInsideaHeadAndNoneForOneThatSentNothing(String sent, String ending, String subject)
      throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    String read = "";
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            null, rulesDenyingOneHost(), Optional.empty(), diagnostics::add, EVERY_HOST_REFUSED
        );
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      String head = partialHead(sent);
      client.getOutputStream()
          .write(head.getBytes(StandardCharsets.US_ASCII));
      client.getOutputStream()
          .flush();
      awaitLines(diagnostics, SETTLE_MILLIS);
      if (ending.equals("RST")) {
        client.setSoLinger(true, 0);
        client.close();
      } else {
        client.shutdownOutput();
        read = new String(client.getInputStream()
            .readAllBytes(), StandardCharsets.ISO_8859_1);
      }
      awaitLines(diagnostics, SETTLE_MILLIS);
    }

    HeadEndedInside seen = new HeadEndedInside(answerRead(read), linesNamingaHead(diagnostics));
    if (subject == null) {
      assertThat(seen)
          .isEqualTo(new HeadEndedInside("nothing", List.of()));
    } else if (ending.equals("RST")) {
      assertThat(seen)
          .isEqualTo(HeadEndedInside.unanswered(subject));
    } else {
      assertThat(seen)
          .isIn(HeadEndedInside.unanswered(subject), HeadEndedInside.answeredEarlyEof(subject));
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"part of a request line", "a request line and part of a field"})
  @Timeout(30)
  void answersNothingToaHeadItsClientEndedInsideWhenJettyShutsItsOutputBeforeItsErrorPageRuns(String sent) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    CountDownLatch clientReadTheEnd = new CountDownLatch(1);
    SandboxErrorHandler errors = new SandboxErrorHandler(new ExchangeLines(diagnostics::add, OptionalLong::empty));
    long started = System.nanoTime();
    HeadEndedInside seen = endedInsideaHeadThrough(sent, diagnostics, endPoint -> endPoint, (request, response, callback) -> {
      clientReadTheEnd.await(REACHED_SECONDS, TimeUnit.SECONDS);
      return errors.handle(request, response, callback);
    }, clientReadTheEnd);

    assertThat(seen)
        .isEqualTo(HeadEndedInside.unanswered(namedSubject(sent)));
    assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
        .isLessThan(FORCED_ORDER_MILLIS);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"part of a request line", "a request line and part of a field"})
  @Timeout(30)
  void answersEarlyEofToaHeadItsClientEndedInsideWhenJettysErrorPageIsWrittenBeforeItShutsItsOutput(String sent) throws Exception {
    long started = System.nanoTime();
    HeadEndedInside seen = endedInsideaHeadThroughItsPageFirst(sent, new CopyOnWriteArrayList<>());

    assertThat(seen)
        .isEqualTo(HeadEndedInside.answeredEarlyEof(namedSubject(sent)));
    assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
        .isLessThan(FORCED_ORDER_MILLIS);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"part of a request line", "a request line and part of a field"})
  @Timeout(30)
  void forcesThePageFirstThroughItsOwnLatchNotThroughTheTimeout(String sent) throws Exception {
    List<Boolean> reached = new CopyOnWriteArrayList<>();

    endedInsideaHeadThroughItsPageFirst(sent, reached);

    assertThat(reached)
        .isNotEmpty()
        .containsOnly(true);
  }

  private static HeadEndedInside endedInsideaHeadThroughItsPageFirst(String sent, List<Boolean> reached) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    CountDownLatch pageWritten = new CountDownLatch(1);
    SandboxErrorHandler errors = new SandboxErrorHandler(new ExchangeLines(diagnostics::add, OptionalLong::empty));
    return endedInsideaHeadThrough(
        sent, diagnostics, endPoint -> shuttingOutputOnceWritten(endPoint, pageWritten, reached), errors, new CountDownLatch(1)
    );
  }

  private static String partialHead(String sent) {
    return switch (sent) {
      case "nothing" -> "";
      case "part of a request line" -> "GET http://allowed.example/x HT";
      case "part of a request line with a port too large for an int" -> "GET http://allowed.example:4294967377/x HT";
      case "a request line with a port too large for an int and part of a field" ->
          "GET http://allowed.example:4294967377/x HTTP/1.1\r\nHost: allo";
      default -> "GET http://allowed.example/x HTTP/1.1\r\nHost: allo";
    };
  }

  private static String namedSubject(String sent) {
    return sent.equals("part of a request line") ? "HTTP <no target>" : "HTTP GET http://allowed.example/x";
  }

  private static List<String> linesNamingaHead(List<String> diagnostics) {
    return diagnostics.stream()
        .filter(written -> written.startsWith("HTTP ") || written.startsWith("CONNECT "))
        .toList();
  }

  private static String answerRead(String read) {
    if (read.isEmpty()) {
      return "nothing";
    }
    int headEnd = read.indexOf("\r\n\r\n");
    Matcher status = STATUS.matcher(read);
    Matcher length = CONTENT_LENGTH.matcher(read);
    if (headEnd < 0 || !status.find() || !length.find()
        || read.length() != headEnd + 4 + Integer.parseInt(length.group(1))) {
      return "not one whole answer: " + read.replace("\r\n", "|");
    }
    return status.group(1);
  }

  private static HeadEndedInside endedInsideaHeadThrough(
      String sent,
      List<String> diagnostics,
      UnaryOperator<EndPoint> wrapping,
      Request.Handler errorHandler,
      CountDownLatch clientReadTheEnd
  ) throws Exception {
    HttpConnectionFactory production = SandboxProxyServer.connectionFactory();
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server, new HttpConnectionFactory(production.getHttpConfiguration()) {
      @Override
      public Connection newConnection(Connector listener, EndPoint endPoint) {
        return production.newConnection(listener, wrapping.apply(endPoint));
      }
    });
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);
    server.setErrorHandler(errorHandler);
    server.setHandler(SandboxProxyServer.handlers(server, rulesDenyingOneHost(), Optional.empty(), "ended-inside", diagnostics::add));
    server.start();
    String read;
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), connector.getLocalPort())) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      String head = partialHead(sent);
      client.getOutputStream()
          .write(head.getBytes(StandardCharsets.US_ASCII));
      client.shutdownOutput();
      read = new String(client.getInputStream()
          .readAllBytes(), StandardCharsets.ISO_8859_1);
      clientReadTheEnd.countDown();
      awaitLines(diagnostics, SETTLE_MILLIS);
    } finally {
      clientReadTheEnd.countDown();
      server.stop();
    }
    return new HeadEndedInside(answerRead(read), linesNamingaHead(diagnostics));
  }

  private static EndPoint shuttingOutputOnceWritten(EndPoint socket, CountDownLatch written, List<Boolean> reached) {
    return (EndPoint) Proxy.newProxyInstance(
        EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> {
          if (method.getName()
              .equals("shutdownOutput")) {
            reached.add(written.await(REACHED_SECONDS, TimeUnit.SECONDS));
          }
          if (method.getName()
              .equals("write")) {
            arguments[0] = new Callback.Nested((Callback) arguments[0]) {
              @Override
              public void succeeded() {
                written.countDown();
                super.succeeded();
              }
            };
          }
          try {
            return method.invoke(socket, arguments);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        }
    );
  }

  @ParameterizedTest(name = "{0} {1}")
  @CsvSource({
      "waiting for the origin, RST, GET, /wait/3000, 0",
      "waiting for the origin, HALF, GET, /wait/3000, 0",
      "read inside its upload, RST, POST, /sink, 65536",
      "read inside its upload, HALF, POST, /sink, 65536",
      "uploading to an origin that pauses, RST, POST, /later/4000, 8000000",
      "uploading to an origin that pauses, HALF, POST, /later/4000, 8000000"
  })
  @Timeout(60)
  void namesOnlyaStatusItWroteForaClientThatLeaves(String phase, String leave, String method, String path, long bodyBytes)
      throws Exception {
    String request = method + " http://allowed.example" + path + " HTTP/1.1\r\nHost: allowed.example\r\n"
        + (method.equals("POST") ? "Content-Length: " + UPLOAD_DECLARED_BYTES + "\r\n" : "") + "\r\n";
    Departure departure = leaving(request, bodyBytes, leave, LEAVE_AFTER_MILLIS, WATCH_MILLIS);

    List<String> terminal = departure.lines()
        .stream()
        .filter(WrittenLine::terminal)
        .toList();
    if (leave.equals("RST")) {
      assertThat(terminal)
          .singleElement()
          .satisfies(line -> assertThat(WrittenLine.statusNamed(line))
              .isEmpty())
          .satisfies(line -> assertThat(line)
              .matches(CLIENTS_SIDE));
    } else {
      assertThat(namedStatuses(departure.lines()))
          .isEqualTo(finalStatuses(departure.got()));
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(120)
  void namesTheStatusTheOriginAnsweredBeforeTheUploadToItFailed(ProxyConnector connector, @TempDir Path socketDirectory)
      throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    Map<String, String> readByPath = new TreeMap<>();
    List<String> notStalled = new ArrayList<>();
    try (
        ResettingAfterItsAnswerOrigin origin = ResettingAfterItsAnswerOrigin.startWithItsHeadOnlyAndItsResetHeld();
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add, origin.resolver()
        )
    ) {
      for (int run = 0; run < STALLED_UPLOAD_RUNS && !namedTheOriginsAnswer(diagnostics); run++) {
        String path = "/upload/" + run;
        try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
          conversation.send("POST http://allowed.example" + path + " HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n"
              + "Content-Length: " + STALLED_UPLOAD_BYTES + "\r\n\r\n");
          StalledUpload upload = StalledUpload.start(conversation.output(), STALLED_UPLOAD_BYTES);
          if (!upload.stalled(STALL_MILLIS, STALL_DEADLINE_MILLIS)) {
            notStalled.add(path + " sent " + upload.sent());
          }
          origin.releaseOneReset();
          readByPath.put(path, statusRead(conversation));
          upload.end();
        }
      }
      awaitLines(diagnostics, SETTLE_MILLIS);
    }
    diagnostics.forEach(line -> System.out.println("ANSWERED-THEN-RESET " + line));

    List<String> lost = readByPath.entrySet()
        .stream()
        .filter(read -> read.getValue()
            .equals("502"))
        .map(Map.Entry::getKey)
        .toList();
    List<String> refusals = diagnostics.stream()
        .filter(line -> line.contains(" refused="))
        .toList();
    assertThat(refusals.stream()
        .map(line -> line.substring("HTTP POST http://allowed.example".length(), line.indexOf(" refused=")))
        .toList())
        .containsExactlyInAnyOrderElementsOf(lost);
    assertThat(notStalled)
        .isEmpty();
    assertThat(refusals)
        .allMatch(line -> line.endsWith(" refused=502 " + RefusalReason.answeredBeforeTheUploadFailed(413))
            || line.endsWith(" refused=502 closed before a response"))
        .anyMatch(line -> line.endsWith(" refused=502 " + RefusalReason.answeredBeforeTheUploadFailed(413)));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("originsThatSendNoFinalAnswerHeadBeforeTheyReset")
  @Timeout(120)
  void namesNoAnswerWhereNoFinalAnswerHeadArrivedBeforeTheUploadToItFailed(
      ProxyConnector connector,
      String name,
      String sent,
      int readBeforeReset,
      String expect,
      List<String> reasons,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    try (
        ResettingAfterItsAnswerOrigin origin = ResettingAfterItsAnswerOrigin.start(sent, readBeforeReset);
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add, origin.resolver()
        )
    ) {
      for (int run = 0; run < NO_ANSWER_HEAD_RUNS; run++) {
        try (ProxyConversation conversation = connector.open(proxy, socketDirectory)) {
          statusAfterUploading(conversation, "POST http://allowed.example/upload/" + run + " HTTP/1.1\r\nHost: allowed.example\r\n"
              + "Connection: close\r\n" + expect + "Content-Length: " + ANSWERED_THEN_RESET_UPLOAD_BYTES + "\r\n\r\n");
        }
      }
      awaitLines(diagnostics, SETTLE_MILLIS);
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains(" refused="))
        .isNotEmpty()
        .allMatch(line -> reasons.stream()
            .anyMatch(reason -> line.endsWith(" refused=502 " + reason)));
  }

  static Stream<Arguments> originsThatSendNoFinalAnswerHeadBeforeTheyReset() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(
                connector, "an interim 100", "HTTP/1.1 100 Continue\r\n\r\n", 32 * 1024, "Expect: 100-continue\r\n",
                List.of("closed before a response")
            ),
            Arguments.of(
                connector, "a head that did not end", "HTTP/1.1 413 Payload Too Large\r\nContent-Le", 0, "",
                List.of("closed before a response", "a response it cannot read")
            )
        ));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("answersWrittenBeforeTheClientsBodyEnded")
  @Timeout(120)
  void saysCloseAndEndsTheConnectionOnEveryAnswerWrittenBeforeTheClientsBodyEndedAndServesTheNextRequestAfterAnyOther(
      ProxyConnector connector,
      String name,
      String host,
      ClientUpload upload,
      @TempDir Path socketDirectory
  ) throws Exception {
    List<String> dead = new ArrayList<>();
    List<String> keptOpen = new ArrayList<>();
    int runsMade = 0;
    try (
        ResettingAfterItsAnswerOrigin origin = ResettingAfterItsAnswerOrigin.start();
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
                NetworkRule.allowHost("*", "every other host")), Optional.empty(), line -> {
            }, origin.resolver()
        )
    ) {
      long started = System.nanoTime();
      for (int run = 0; upload.continues(run, started) && dead.isEmpty() && keptOpen.isEmpty(); run++) {
        runsMade++;
        try (ProxyConversation conversation = connector.openResettingOnClose(proxy, socketDirectory)) {
          sendUpload(conversation, host, upload.chunked(), upload.bytes());
          String answer = wholeAnswer(conversation);
          boolean answered = STATUS.matcher(answer)
              .find();
          boolean close = CONNECTION_CLOSE.matcher(answer)
              .find();
          if (answered && !close && !servesAnotherRequest(conversation)) {
            dead.add("dead after a kept " + answer.substring(0, answer.indexOf("\r\n")));
          }
          if (answered && close && !ends(conversation)) {
            keptOpen.add("still open after close on " + answer.substring(0, answer.indexOf("\r\n")));
          }
        }
      }
    }

    assertThat(dead)
        .isEmpty();
    assertThat(keptOpen)
        .isEmpty();
    assertThat(runsMade)
        .isEqualTo(upload.runs());
  }

  static Stream<Arguments> answersWrittenBeforeTheClientsBodyEnded() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(connector, "an origin that answers and resets the upload", "allowed.example", COUNTED_UPLOAD),
            Arguments.of(connector, "the proxy's own refusal", "denied.example", COUNTED_UPLOAD),
            Arguments.of(connector, "the proxy's own refusal of a chunked upload", "denied.example", CHUNKED_UPLOAD)
        ));
  }

  @ParameterizedTest(name = "{0} {1} {2}")
  @MethodSource("refusalsOfBodiesJettyReadsToTheirEndOrNot")
  void saysCloseOnaRefusalWhoseBodyJettyCannotReadToItsEndAndServesTheNextRequestAfterOneItCan(
      ProxyConnector connector,
      RefusedTarget target,
      String name,
      List<String> writes,
      String outcome,
      @TempDir Path socketDirectory
  ) throws Exception {
    String seen;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
                NetworkRule.allowHost("*", "every other host")), Optional.empty(), line -> {
            }, EVERY_HOST_REFUSED
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(target.head(connector, proxy) + writes.getFirst());
      for (String later : writes.subList(1, writes.size())) {
        Thread.sleep(SETTLE_MILLIS);
        conversation.send(later);
      }
      seen = outcome(conversation);
    }

    assertThat(seen)
        .isEqualTo(outcome);
  }

  static Stream<Arguments> refusalsOfBodiesJettyReadsToTheirEndOrNot() {
    String chunked = "Transfer-Encoding: chunked\r\n\r\n";
    String closed = "403, close, then the end";
    String served = "403, kept, then the next request served";
    Stream<Arguments> budget = Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(RefusedTarget.values())
            .flatMap(target -> Stream.of(
                Arguments.of(connector, target, "15 chunks", List.of(chunked + "1\r\nx\r\n".repeat(15) + "0\r\n\r\n"), served),
                Arguments.of(connector, target, "16 chunks", List.of(chunked + "1\r\nx\r\n".repeat(16) + "0\r\n\r\n"), closed)
            )));
    Stream<Arguments> framing = Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(connector, RefusedTarget.DENIED, "chunk lines ending in a bare line feed", List.of(
                chunked + "5\nabcde\n0\n\n"
            ), closed),
            Arguments.of(connector, RefusedTarget.DENIED, "a chunk extension with a space", List.of(
                chunked + "5;a b\r\nabcde\r\n0\r\n\r\n"
            ), closed),
            Arguments.of(connector, RefusedTarget.DENIED, "a trailer line with no colon", List.of(
                chunked + "5\r\nabcde\r\n0\r\nnot a field\r\n\r\n"
            ), closed),
            Arguments.of(connector, RefusedTarget.DENIED, "a chunk size of 16 digits with its data later", List.of(
                chunked + "0000000000000005\r\n", "hello\r\n0\r\n\r\n"
            ), closed)
        ));
    return Stream.concat(budget, framing);
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("uploadsHeldWhileTheOriginResets")
  void saysCloseAndEndsTheConnectionOnItsOwn502WrittenBeforeTheUploadIsReportedSent(
      ProxyConnector connector,
      String name,
      String framedBody,
      @TempDir Path socketDirectory
  ) throws Exception {
    Optional<String> seen = Optional.empty();
    for (int attempt = 0; attempt < HELD_UPLOAD_ATTEMPTS && seen.isEmpty(); attempt++) {
      seen = heldUploadOutcome(connector, framedBody, Files.createDirectory(socketDirectory.resolve("attempt-" + attempt)));
    }

    assertThat(seen)
        .contains("502, close, then the end");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("uploadsHeldWhileTheOriginResets")
  void saysCloseAndEndsTheConnectionOnIts502ToaHostWhoseNameDoesNotResolve(
      ProxyConnector connector,
      String name,
      String framedBody,
      @TempDir Path socketDirectory
  ) throws Exception {
    String seen;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), line -> {
            }, (host, port, context, promise) -> promise.failed(new UnknownHostException(host))
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send("POST http://unresolved.example/x HTTP/1.1\r\nHost: unresolved.example\r\n" + framedBody);
      seen = outcome(conversation);
    }

    assertThat(seen)
        .isEqualTo("502, close, then the end");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("uploadsHeldWhileTheOriginResets")
  void readsaLowerCaseConnectAsAnOrdinaryMethodAndClosesItsOwn502WrittenBeforeTheUploadIsReportedSent(
      ProxyConnector connector,
      String name,
      String framedBody,
      @TempDir Path socketDirectory
  ) throws Exception {
    Optional<String> seen = Optional.empty();
    for (int attempt = 0; attempt < HELD_UPLOAD_ATTEMPTS && seen.isEmpty(); attempt++) {
      seen = heldUploadOutcome(
          connector, "connect http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\n" + framedBody,
          Files.createDirectory(socketDirectory.resolve("attempt-" + attempt))
      );
    }

    assertThat(seen)
        .contains("502, close, then the end");
  }

  private static Optional<String> heldUploadOutcome(ProxyConnector connector, String framedBody, Path socketDirectory)
      throws Exception {
    String request = framedBody.startsWith("connect ") ? framedBody
        : "POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\n" + framedBody;
    Server proxyServer = new Server();
    try (
        HeldUploadOrigin origin = HeldUploadOrigin.start();
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
                NetworkRule.allowHost("*", "every other host")), Optional.empty(), line -> {
            }, origin.resolver(), proxyServer
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      origin.holdsTheUploadsOf(proxyServer);
      conversation.send(request);
      assertThat(origin.awaitTheUploadHeld())
          .isTrue();
      boolean wholeRequestRead = HeldUploadOrigin.awaitTheWholeRequestRead(proxyServer, request.length());
      assertThat(origin.resetTheUpstream())
          .isTrue();
      origin.releaseTheUpload();
      String seen = outcome(conversation);
      return wholeRequestRead && !origin.uploadReportedSent() ? Optional.of(seen) : Optional.empty();
    }
  }

  static Stream<Arguments> uploadsHeldWhileTheOriginResets() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(connector, "counted", "Content-Length: 5\r\n\r\nabcde"),
            Arguments.of(connector, "chunked", "Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n")
        ));
  }

  static String outcome(ProxyConversation conversation) {
    String answer = wholeAnswer(conversation);
    Matcher status = STATUS.matcher(answer);
    if (!status.find()) {
      return "no answer";
    }
    if (CONNECTION_CLOSE.matcher(answer)
        .find()) {
      return status.group(1) + ", close, then " + (ends(conversation) ? "the end" : "the connection still open");
    }
    return status.group(1) + ", kept, then " + (servesAnotherRequest(conversation) ? "the next request served" : "a dead connection");
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("answersWrittenAfterTheClientsWholeBody")
  void servesTheNextRequestOnaConnectionWhoseAnswerCameAfterTheClientsWholeBody(
      ProxyConnector connector,
      String name,
      String host,
      String framedBody,
      @TempDir Path socketDirectory
  ) throws Exception {
    String answer;
    boolean served;
    Semaphore reportedSent = new Semaphore(0);
    Server proxyServer = new Server();
    try (
        RecordingUpstream upstream = RecordingUpstream.startAnsweringOnce(reportedSent);
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
                NetworkRule.allowHost("*", "every other host")), Optional.empty(), line -> {
            }, (requested, port, context, promise) -> promise.succeeded(
                List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), upstream.port()))
            ), proxyServer
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      proxyServer.getContainedBeans(HttpClient.class)
          .forEach(client -> client.getRequestListeners()
              .addSuccessListener(request -> reportedSent.release()));
      conversation.send("POST http://" + host + "/x HTTP/1.1\r\nHost: " + host + "\r\n" + framedBody);
      answer = wholeAnswer(conversation);
      served = servesAnotherRequest(conversation);
    }

    assertThat(answer)
        .doesNotContainIgnoringCase("Connection: close");
    assertThat(served)
        .isTrue();
  }

  static Stream<Arguments> answersWrittenAfterTheClientsWholeBody() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(connector, "an origin that read the whole counted body", "allowed.example", COUNTED_BODY),
            Arguments.of(connector, "an origin that read the whole chunked body", "allowed.example", CHUNKED_BODY),
            Arguments.of(connector, "the proxy's own refusal of a counted body", "denied.example", COUNTED_BODY),
            Arguments.of(connector, "the proxy's own refusal of a chunked body", "denied.example", CHUNKED_BODY)
        ));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("answersJettyEndsTheConnectionAfter")
  void saysCloseOnEveryAnswerJettyEndsTheConnectionAfter(
      ProxyConnector connector,
      String name,
      byte[] head,
      @TempDir Path socketDirectory
  ) throws Exception {
    String answer;
    boolean ended;
    try (
        SandboxProxyServer proxy = connector.start(
            socketDirectory, List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied")), Optional.empty(),
            line -> {
            }, EVERY_HOST_REFUSED
        );
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      try {
        conversation.send(head);
        conversation.send(new byte[ANSWERED_THEN_RESET_UPLOAD_BYTES]);
      } catch (IOException stoppedReading) {
        NoOp.ignore(stoppedReading);
      }
      answer = wholeAnswer(conversation);
      ended = ends(conversation);
    }

    assertThat(answer)
        .startsWith("HTTP/1.1 4")
        .containsPattern(CONNECTION_CLOSE);
    assertThat(ended)
        .isTrue();
  }

  static Stream<Arguments> answersJettyEndsTheConnectionAfter() {
    String upload = "Content-Length: " + ANSWERED_THEN_RESET_UPLOAD_BYTES + "\r\n\r\n";
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
            Arguments.of(connector, "an HTTP/1.0 upload a rule denies", ("POST http://denied.example/x HTTP/1.0\r\n" + upload)
                .getBytes(StandardCharsets.ISO_8859_1)),
            Arguments.of(
                connector, "an HTTP/1.0 keep-alive upload refused for its port",
                ("POST http://a.example:4294967377/x HTTP/1.0\r\nConnection: keep-alive\r\n" + upload)
                    .getBytes(StandardCharsets.ISO_8859_1)
            ),
            Arguments.of(
                connector, "an upload whose request line Jetty refuses",
                ("POST http://denied.example/x" + (char) 1 + " HTTP/1.1\r\nHost: denied.example\r\n" + upload)
                    .getBytes(StandardCharsets.ISO_8859_1)
            ),
            Arguments.of(connector, "the first byte of a TLS record", new byte[] {0x16})
        ));
  }

  static void sendUpload(ProxyConversation conversation, String host, boolean chunked, int bytes) {
    try {
      conversation.send("POST http://" + host + "/x HTTP/1.1\r\nHost: " + host + "\r\n" + (chunked
          ? "Transfer-Encoding: chunked\r\n\r\n" + Integer.toHexString(bytes) + "\r\n"
          : "Content-Length: " + bytes + "\r\n\r\n"));
      conversation.send(new byte[bytes]);
      if (chunked) {
        conversation.send("\r\n0\r\n\r\n");
      }
    } catch (IOException stoppedReading) {
      keepInterrupt(stoppedReading);
    }
  }

  static String wholeAnswer(ProxyConversation conversation) {
    try {
      String head = conversation.readHead();
      Matcher length = CONTENT_LENGTH.matcher(head);
      if (length.find()) {
        conversation.input()
            .readNBytes(Integer.parseInt(length.group(1)));
      }
      return head;
    } catch (IOException ended) {
      keepInterrupt(ended);
      return "";
    }
  }

  static boolean ends(ProxyConversation conversation) {
    try {
      return conversation.input()
          .read() < 0;
    } catch (IOException ended) {
      keepInterrupt(ended);
      return !(ended instanceof InterruptedIOException);
    }
  }

  private static void keepInterrupt(IOException failure) {
    if (failure instanceof InterruptedIOException && !(failure instanceof SocketTimeoutException)) {
      Thread.currentThread()
          .interrupt();
    }
  }

  static boolean servesAnotherRequest(ProxyConversation conversation) {
    try {
      conversation.send("GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n");
      return conversation.readHead()
          .startsWith("HTTP/1.1 403 ");
    } catch (IOException ended) {
      keepInterrupt(ended);
      return false;
    }
  }

  private static boolean namedTheOriginsAnswer(List<String> diagnostics) {
    return diagnostics.stream()
        .anyMatch(line -> line.endsWith(" refused=502 " + RefusalReason.answeredBeforeTheUploadFailed(413)));
  }

  private static String statusAfterUploading(ProxyConversation conversation, String head) throws IOException {
    try {
      conversation.send(head);
      conversation.send(new byte[ANSWERED_THEN_RESET_UPLOAD_BYTES]);
    } catch (IOException refused) {
      NoOp.ignore(refused);
    }
    return statusRead(conversation);
  }

  private static String statusRead(ProxyConversation conversation) {
    ByteArrayOutputStream read = new ByteArrayOutputStream();
    byte[] buffer = new byte[BODY_PART_BYTES];
    try {
      for (int got = conversation.input()
          .read(buffer); got >= 0; got = conversation.input()
          .read(buffer)) {
        read.write(buffer, 0, got);
      }
    } catch (IOException ended) {
      NoOp.ignore(ended);
    }
    Matcher status = STATUS.matcher(read.toString(StandardCharsets.ISO_8859_1));
    return status.find() ? status.group(1) : "nothing";
  }

  @Test
  @Timeout(30)
  void takesaClientThatClosedBeforeItsAnswerForAnsweredWhenTheKernelAcceptsTheAnswer() throws Exception {
    Departure departure = leaving(
        "GET http://allowed.example/wait/3000 HTTP/1.1\r\nHost: allowed.example\r\n\r\n", 0, "CLOSE", LEAVE_AFTER_MILLIS, ORIGIN_WAIT_MILLIS
    );

    assertThat(departure.lines())
        .containsExactly("HTTP GET http://allowed.example/wait/3000 decision=ALLOW");
  }

  @Test
  @Timeout(90)
  void namesTheClientsSideForaClientThatLeavesInsideaLargeUploadToaSlowOrigin() throws Exception {
    Departure departure = leaving(
        "POST http://allowed.example/slow HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: " + LARGE_UPLOAD_BYTES + "\r\n\r\n",
        LARGE_UPLOAD_BYTES, "RST", LARGE_UPLOAD_LEAVE_MILLIS, IDLE_TIMEOUT_WATCH_MILLIS
    );

    assertThat(departure.lines())
        .filteredOn(WrittenLine::terminal)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("HTTP POST http://allowed.example/slow " + RefusalReason.WITHOUT_ANSWER + " ")
            .matches(CLIENTS_SIDE));
  }

  @Test
  @Timeout(90)
  void namesTheClientsSideForaClientThatLeavesWhileTheOriginStalls() throws Exception {
    Departure departure = leaving(
        "GET http://allowed.example/stall HTTP/1.1\r\nHost: allowed.example\r\n\r\n", 0, "RST", LEAVE_AFTER_MILLIS, IDLE_TIMEOUT_WATCH_MILLIS
    );

    assertThat(departure.lines())
        .filteredOn(WrittenLine::terminal)
        .containsExactly("HTTP GET http://allowed.example/stall " + RefusalReason.WITHOUT_ANSWER + " " + RefusalReason.CLIENTS_CONNECTION);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("answersTheClientStaysOrLeavesFor")
  @Timeout(120)
  void namesTheStatusesItWroteToaClientThatStaysAndNoneToaClientThatResetsBeforeItsAnswer(
      String name,
      String request,
      String askAnswer,
      ClientLeaving leaving,
      int rounds
  ) throws Exception {
    for (int round = 0; round < rounds; round++) {
      Departure exchange = answered(request, askAnswer, leaving);

      if (leaving == ClientLeaving.STAYS) {
        assertThat(namedStatuses(exchange.lines()))
            .isEqualTo(finalStatuses(exchange.got()));
      } else {
        assertThat(exchange.lines()
            .stream()
            .filter(WrittenLine::terminal)
            .count())
            .isLessThanOrEqualTo(1);
      }
      if (leaving == ClientLeaving.RESETS_BEFORE_ITS_ANSWER) {
        assertThat(exchange.lines())
            .noneMatch(line -> WrittenLine.statusNamed(line)
                .isPresent())
            .filteredOn(WrittenLine::terminal)
            .hasSize(1);
      }
      if (leaving == ClientLeaving.RESETS_AFTER_ITS_ANSWER_WAS_WRITTEN) {
        assertThat(exchange.lines())
            .filteredOn(WrittenLine::terminal)
            .singleElement()
            .satisfies(line -> assertThat(WrittenLine.statusNamed(line))
                .contains("403"));
      }
    }
  }

  static Stream<Arguments> answersTheClientStaysOrLeavesFor() {
    String close = "Connection: close\r\n\r\n";
    return Stream.of(
        Arguments.of("a forward the origin answers", "GET http://allowed.example/small HTTP/1.1\r\nHost: allowed.example\r\n" + close, "", ClientLeaving.STAYS, 3),
        Arguments.of("a denied forward", "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n" + close, "", ClientLeaving.STAYS, 3),
        Arguments.of("a forward to a port nothing listens on", "GET http://refused.example/ HTTP/1.1\r\nHost: refused.example\r\n" + close, "",
            ClientLeaving.STAYS, 3),
        Arguments.of("a forward the origin continues", "POST http://allowed.example/continue HTTP/1.1\r\nHost: allowed.example\r\n"
            + "Content-Length: 2\r\nExpect: 100-continue\r\n" + close + "hi", "", ClientLeaving.STAYS, 3),
        Arguments.of(
            "an allowed tunnel", "CONNECT echo.example:443 HTTP/1.1\r\nHost: echo.example:443\r\n\r\n", "", ClientLeaving.STAYS, 3
        ),
        Arguments.of(
            "a denied tunnel", "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n", "", ClientLeaving.STAYS, 3
        ),
        Arguments.of(
            "a port Jetty refuses", "GET http://bad.example:99999/ HTTP/1.1\r\nHost: bad.example:99999\r\n\r\n", "", ClientLeaving.STAYS, 3
        ),
        Arguments.of("a field Jetty refuses as too long", "GET http://bad.example/ HTTP/1.1\r\nHost: bad.example\r\nX-Big: "
            + "x".repeat(LONG_FIELD_BYTES) + "\r\n\r\n", "", ClientLeaving.STAYS, 3),
        Arguments.of("a port Jetty refuses after an answered request", "GET http://allowed.example/small HTTP/1.1\r\nHost: allowed.example\r\n\r\n"
            + "GET http://bad.example:99999/ HTTP/1.1\r\nHost: bad.example:99999\r\n\r\n", "", ClientLeaving.STAYS, 3),
        Arguments.of("an origin form with no Host after an answered request", "GET http://allowed.example/small HTTP/1.1\r\n"
            + "Host: allowed.example\r\n\r\nGET /second HTTP/1.1\r\n\r\n", "", ClientLeaving.STAYS, 3),
        Arguments.of("a client that resets before the origin answers", "GET http://held.example/ HTTP/1.1\r\nHost: held.example\r\n"
            + close, "", ClientLeaving.RESETS_BEFORE_ITS_ANSWER, 3),
        Arguments.of(
            "a client that resets before its tunnel connects", "CONNECT echo.example:443 HTTP/1.1\r\nHost: echo.example:443\r\n\r\n",
            "ALLOW", ClientLeaving.RESETS_BEFORE_ITS_ANSWER, 3
        ),
        Arguments.of("a client that resets before its denial", "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n" + close, "DENY",
            ClientLeaving.RESETS_BEFORE_ITS_ANSWER, 3),
        Arguments.of("a client that resets only after its denial was written", "GET http://denied.example/ HTTP/1.1\r\n"
            + "Host: denied.example\r\n" + close, "DENY", ClientLeaving.RESETS_AFTER_ITS_ANSWER_WAS_WRITTEN, 3),
        Arguments.of("a client that resets as soon as it sent a port Jetty refuses",
            "GET http://bad.example:99999/ HTTP/1.1\r\nHost: bad.example:99999\r\n\r\n", "", ClientLeaving.RESETS_AT_ONCE, RESETS_AT_ONCE)
    );
  }

  @Test
  @Timeout(30)
  void namesThe500JettyWritesForAnOriginResponseHeadTooLargeForIt() throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    String got;
    try (
        ServerSocket origin = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            null, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), diagnostics::add,
            (host, port, context, promise) -> promise.succeeded(
                List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.getLocalPort()))
            )
        );
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> answerWithaLongField(origin));
      client.setSoTimeout(CLIENT_READ_MILLIS);
      client.getOutputStream()
          .write("GET http://big.example/x HTTP/1.1\r\nHost: big.example\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
      got = untilItsPageEnds(client.getInputStream());
      awaitTerminalLine(diagnostics);
    }

    assertThat(finalStatuses(got))
        .containsExactly("500");
    assertThat(diagnostics)
        .filteredOn(WrittenLine::terminal)
        .containsExactly("HTTP GET http://big.example/x refused=500 Response Header Fields Too Large");
  }

  private static String untilItsPageEnds(InputStream in) throws IOException {
    ByteArrayOutputStream got = new ByteArrayOutputStream();
    while (!got.toString(StandardCharsets.ISO_8859_1)
        .endsWith(" Server Error\n")) {
      int read = in.read();
      if (read < 0) {
        break;
      }
      got.write(read);
    }
    return got.toString(StandardCharsets.ISO_8859_1);
  }

  private static void answerWithaLongField(ServerSocket origin) {
    try (Socket connection = origin.accept()) {
      InputStream in = connection.getInputStream();
      StringBuilder head = new StringBuilder();
      while (!head.toString()
          .endsWith("\r\n\r\n")) {
        int read = in.read();
        if (read < 0) {
          return;
        }
        head.append((char) read);
      }
      connection.getOutputStream()
          .write(("HTTP/1.1 200 OK\r\nX-Long: " + "a".repeat(LONG_FIELD_BYTES) + "\r\nContent-Length: 2\r\n\r\nok")
              .getBytes(StandardCharsets.ISO_8859_1));
      in.read();
    } catch (IOException ended) {
      return;
    }
  }

  @Test
  @Timeout(60)
  void answersaChunkedAnswerWholeAndInChunksToaClientThatCloses() throws Exception {
    byte[] received;
    try (
        PathOrigin origin = PathOrigin.start();
        SandboxProxyServer proxy = ProxyConnector.TCP.start(null, rulesDenyingOneHost(), Optional.empty(), line -> {
        }, origin.resolver());
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      client.getOutputStream()
          .write("GET http://allowed.example/chunked HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"
              .getBytes(StandardCharsets.ISO_8859_1));
      received = client.getInputStream()
          .readAllBytes();
    }
    String text = new String(received, StandardCharsets.ISO_8859_1);
    String chunk = new String(PathOrigin.pattern(PathOrigin.CHUNK_BYTES), StandardCharsets.ISO_8859_1);

    assertThat(text)
        .startsWith("HTTP/1.1 200 OK\r\n")
        .endsWith("\r\n0\r\n\r\n");
    assertThat(HttpTester.parseResponse(text)
        .getContent())
        .isEqualTo(chunk.repeat(PathOrigin.CHUNKS));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("exchangesWithTheBytesTheyAnswer")
  @Timeout(60)
  void answersEachExchangeWithExactlyTheseBytes(String name, List<String> writes, String digest) throws Exception {
    ByteArrayOutputStream received = new ByteArrayOutputStream();
    try (
        PathOrigin origin = PathOrigin.start();
        SandboxProxyServer proxy = ProxyConnector.TCP.start(null, rulesDenyingOneHost(), Optional.empty(), line -> {
        }, origin.resolver());
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      client.setSoTimeout(CLIENT_READ_MILLIS);
      Thread reader = Thread.ofPlatform()
          .daemon()
          .start(() -> read(client, received, false));
      for (String write : writes) {
        client.getOutputStream()
            .write(write.equals(TUNNEL_BYTES) ? PathOrigin.pattern(TUNNEL_BYTE_COUNT) : write.getBytes(StandardCharsets.ISO_8859_1));
        client.getOutputStream()
            .flush();
        Thread.sleep(SETTLE_MILLIS);
      }
      if (writes.contains(TUNNEL_BYTES)) {
        awaitBytes(received, TUNNEL_ANSWER_BYTES + TUNNEL_BYTE_COUNT);
        client.close();
      }
      reader.join(READER_JOIN_MILLIS);
    }

    synchronized (received) {
      assertThat(HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256")
              .digest(received.toByteArray())))
          .isEqualTo(digest);
    }
  }

  static Stream<Arguments> exchangesWithTheBytesTheyAnswer() {
    String close = "Connection: close\r\n\r\n";
    byte[] upload = PathOrigin.pattern(UPLOAD_BYTE_COUNT);
    return Stream.of(
        Arguments.of("a small answer", List.of("GET http://allowed.example/small HTTP/1.1\r\nHost: allowed.example\r\n" + close),
            "dcb10cb1d725b0c2f9b8af08bea0b37dbf740212abf7d1223e51b4d59f63c0dc"
        ),
        Arguments.of("a large answer", List.of("GET http://allowed.example/big HTTP/1.1\r\nHost: allowed.example\r\n" + close),
            "dcda66420eb3ecaa520bf7aa67e28e3b9b310fbd62945a35edcf0a315872d5df"
        ),
        Arguments.of("three pipelined answers", List.of(("GET http://allowed.example/p1 HTTP/1.1\r\nHost: allowed.example\r\n\r\n"
            + "GET http://allowed.example/p2 HTTP/1.1\r\nHost: allowed.example\r\n\r\n"
            + "GET http://allowed.example/p3 HTTP/1.1\r\nHost: allowed.example\r\n" + close)),
            "5bf238045124e8c668bec751b8541f245a71c9832d55d981c2084a70883be91c"
        ),
        Arguments.of("an answered upload", List.of("POST http://allowed.example/echo HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: "
            + upload.length + "\r\n" + close + new String(upload, StandardCharsets.ISO_8859_1)),
            "f9656f776d91730f2e0c04fae36156e7ddbe9b223e2dcc5220813726fda7ebd2"
        ),
        Arguments.of("an upload the origin continues", List.of("POST http://allowed.example/continue HTTP/1.1\r\nHost: allowed.example\r\n"
            + "Expect: 100-continue\r\nContent-Length: 5\r\n" + close, "hello"),
            "7a7f4d3f44a69df5ebc48ae6d7df849c2186520fac3dbb50c3ce39176388c74d"
        ),
        Arguments.of("a tunnel", List.of("CONNECT echo.example:443 HTTP/1.1\r\nHost: echo.example:443\r\n\r\n", TUNNEL_BYTES),
            "075eaf3d9cf84f8b712df04313b9f41b8f0fe8daf73efbf1ea4f66f347054e17"
        ),
        Arguments.of("a denied forward", List.of("GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n" + close),
            "03a6ab1c5f60cf173f85994c507abbf902fb100e6eee22756f19135e23057c3b"
        ),
        Arguments.of("a denied tunnel", List.of("CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n"),
            "03a6ab1c5f60cf173f85994c507abbf902fb100e6eee22756f19135e23057c3b"
        ),
        Arguments.of("a port Jetty refuses", List.of("GET http://allowed.example:99999/ HTTP/1.1\r\nHost: allowed.example:99999\r\n\r\n"),
            "e1f55730f2f6538c5927add53b97292486756be2f8f4031448cab49a4a288375"
        ),
        Arguments.of("a target Jetty refuses as too long", List.of("GET http://allowed.example/" + "l".repeat(LONG_FIELD_BYTES)
            + " HTTP/1.1\r\nHost: allowed.example\r\n\r\n"),
            "10eae30b130a15d7afff2960a135d778e6cb8d4394610c6d0837bdfe14eb337b"
        ),
        Arguments.of("an unreadable host", List.of("GET http://ÿbad.example/ HTTP/1.1\r\nHost: ÿbad.example\r\n\r\n"),
            "e1f55730f2f6538c5927add53b97292486756be2f8f4031448cab49a4a288375"
        ),
        Arguments.of("a forward to a port nothing listens on", List.of("GET http://refused.example/ HTTP/1.1\r\nHost: refused.example\r\n" + close),
            "38706c8813665b62b25fc1e771b5ecee9fe52a473678efef90046fe0d70ed742"
        ),
        Arguments.of("a tunnel to a port nothing listens on", List.of(
                "CONNECT refused.example:443 HTTP/1.1\r\nHost: refused.example:443\r\n\r\n"
            ),
            "38706c8813665b62b25fc1e771b5ecee9fe52a473678efef90046fe0d70ed742"
        ),
        Arguments.of("a head Jetty refuses after an answered one", List.of("GET http://allowed.example/k1 HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
            "GET * HTTP/1.0\r\n\r\n"),
            "c7035fbd35041cb803387f649c049ce90813beff51dc833db7a9d8083d8ff029"
        )
    );
  }

  private static void awaitBytes(ByteArrayOutputStream received, long count) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(READER_JOIN_MILLIS);
    while (System.nanoTime() < deadline) {
      synchronized (received) {
        if (received.size() >= count) {
          return;
        }
      }
      Thread.sleep(POLL_MILLIS);
    }
  }

  private Departure answered(String request, String askAnswer, ClientLeaving leaving) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    ByteArrayOutputStream received = new ByteArrayOutputStream();
    CountDownLatch reached = new CountDownLatch(1);
    CountDownLatch reset = new CountDownLatch(1);
    Optional<NetworkAskHandler> ask = askAnswer.isEmpty() ? Optional.empty() : Optional.of(asked -> {
      reached.countDown();
      return CompletableFuture.supplyAsync(() -> {
        awaitUninterruptibly(reset);
        return Decision.valueOf(askAnswer);
      }, LATER);
    });
    List<NetworkRule> rules = askAnswer.isEmpty() ? rulesDenyingOneHost() : List.of();
    Server server = new Server();
    try (
        PathOrigin origin = PathOrigin.start();
        HeldOrigin held = HeldOrigin.start(reached, reset);
        SandboxProxyServer proxy = ProxyConnector.TCP.start(null, rules, ask, diagnostics::add, (host, port, context, promise) -> {
          if (host.startsWith("held")) {
            promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), held.port())));
          } else {
            origin.resolver()
                .resolve(host, port, context, promise);
          }
        }, server)
    ) {
      try (Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())) {
        client.setSoTimeout(CLIENT_READ_MILLIS);
        client.getOutputStream()
            .write(request.getBytes(StandardCharsets.ISO_8859_1));
        if (leaving == ClientLeaving.STAYS) {
          read(client, received, request.startsWith("CONNECT"));
        } else {
          if (leaving != ClientLeaving.RESETS_AT_ONCE) {
            reached.await();
          }
          if (leaving == ClientLeaving.RESETS_AFTER_ITS_ANSWER_WAS_WRITTEN) {
            reset.countDown();
            awaitTerminalLine(diagnostics);
          }
          client.setSoLinger(true, 0);
          client.close();
          if (leaving == ClientLeaving.RESETS_BEFORE_ITS_ANSWER) {
            awaitTheResetAtTheProxy(server);
          }
          reset.countDown();
        }
      }
      if (leaving != ClientLeaving.STAYS && leaving != ClientLeaving.RESETS_AT_ONCE) {
        awaitTerminalLine(diagnostics);
      }
      awaitLines(diagnostics, SETTLE_MILLIS);
      return new Departure(received.toString(StandardCharsets.ISO_8859_1), withoutProxyLines(diagnostics));
    }
  }

  private static void awaitTheResetAtTheProxy(Server server) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(RESET_SEEN_MILLIS);
    while (!resetReachedTheProxy(server)) {
      if (System.nanoTime() >= deadline) {
        throw new IllegalStateException("the proxy's end of the connection never reported the client's reset");
      }
      Thread.sleep(POLL_MILLIS);
    }
  }

  private static boolean resetReachedTheProxy(Server server) {
    for (Connector connector : server.getConnectors()) {
      for (EndPoint endPoint : connector.getConnectedEndPoints()) {
        if (endPoint instanceof SocketChannelEndPoint channel && !reportsItsEnd(channel)) {
          return false;
        }
      }
    }
    return true;
  }

  private static boolean reportsItsEnd(SocketChannelEndPoint channel) {
    try {
      return channel.getChannel()
          .read(ByteBuffer.allocate(1)) < 0;
    } catch (IOException reset) {
      return true;
    }
  }

  private static void awaitTerminalLine(List<String> diagnostics) throws InterruptedException {
    while (diagnostics.stream()
        .noneMatch(WrittenLine::terminal)) {
      Thread.sleep(POLL_MILLIS);
    }
  }

  private static Departure leaving(String request, long bodyBytes, String leave, long leaveAfterMillis, long watchMillis) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    ByteArrayOutputStream received = new ByteArrayOutputStream();
    try (
        PathOrigin origin = PathOrigin.start();
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            null, rulesDenyingOneHost(), Optional.empty(), diagnostics::add, origin.resolver()
        );
        Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
    ) {
      client.setSoTimeout((int) watchMillis);
      OutputStream out = client.getOutputStream();
      out.write(request.getBytes(StandardCharsets.ISO_8859_1));
      out.flush();
      Thread.ofPlatform()
          .daemon()
          .start(() -> send(out, bodyBytes));
      Thread.sleep(leaveAfterMillis);
      Thread reader = null;
      switch (leave) {
        case "RST" -> {
          client.setSoLinger(true, 0);
          client.close();
        }
        case "HALF" -> {
          client.shutdownOutput();
          reader = Thread.ofPlatform()
              .daemon()
              .start(() -> read(client, received, false));
        }
        default -> client.close();
      }
      long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(watchMillis);
      while (System.nanoTime() < deadline && diagnostics.stream()
          .noneMatch(WrittenLine::terminal) && (reader == null || reader.isAlive())) {
        Thread.sleep(POLL_MILLIS);
      }
      if (reader != null) {
        reader.join(watchMillis);
      }
      awaitLines(diagnostics, SETTLE_MILLIS);
      return new Departure(received.toString(StandardCharsets.ISO_8859_1), withoutProxyLines(diagnostics));
    }
  }

  private static void send(OutputStream out, long bodyBytes) {
    byte[] part = PathOrigin.pattern(BODY_PART_BYTES);
    try {
      for (long sent = 0; sent < bodyBytes; sent += part.length) {
        out.write(part);
      }
      out.flush();
    } catch (IOException gone) {
      return;
    }
  }

  private static void awaitLines(List<String> diagnostics, long quietMillis) throws InterruptedException {
    int seen = -1;
    while (seen != diagnostics.size()) {
      seen = diagnostics.size();
      Thread.sleep(quietMillis);
    }
  }

  private static List<String> withoutProxyLines(List<String> diagnostics) {
    return diagnostics.stream()
        .filter(line -> !line.startsWith("proxy "))
        .toList();
  }

  private static List<String> namedStatuses(List<String> lines) {
    List<String> statuses = new ArrayList<>();
    for (int index = 0; index < lines.size(); index++) {
      String line = lines.get(index);
      String subject = line.replaceFirst(" decision=ALLOW$", "");
      boolean endedLater = lines.subList(index + 1, lines.size())
          .stream()
          .anyMatch(later -> later.startsWith(subject + " ") && WrittenLine.terminal(later));
      if (line.endsWith(" decision=ALLOW") && !endedLater) {
        statuses.add("200");
      }
      WrittenLine.statusNamed(line)
          .ifPresent(statuses::add);
    }
    return statuses;
  }

  private static List<String> finalStatuses(String got) {
    List<String> statuses = new ArrayList<>();
    Matcher status = ANY_STATUS.matcher(got);
    while (status.find()) {
      if (!status.group(1)
          .startsWith("1")) {
        statuses.add(status.group(1));
      }
    }
    return statuses;
  }

  private static void awaitUninterruptibly(CountDownLatch latch) {
    boolean interrupted = false;
    while (true) {
      try {
        latch.await();
        break;
      } catch (InterruptedException again) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static List<NetworkRule> rulesDenyingOneHost() {
    return List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "deny"), NetworkRule.allowHost("*", "every host"));
  }

  private static Optional<String> disagreement(ExchangeRacingTheClose kind, String got, List<String> lines) {
    Matcher answered = STATUS.matcher(got);
    String status = answered.find() ? answered.group(1) : "nothing";
    boolean whole = kind.tunnel() || got.endsWith("ok");
    List<String> terminal = lines.stream()
        .filter(WrittenLine::terminal)
        .toList();
    String seen = "client=" + got.replace("\r\n", "|") + " lines=" + lines;
    if (terminal.size() > 1 || lines.stream()
        .filter(line -> line.contains(" decision="))
        .count() > 1) {
      return Optional.of("several lines " + seen);
    }
    if (lines.isEmpty()) {
      return status.equals("nothing") ? Optional.empty() : Optional.of("no line " + seen);
    }
    if (terminal.isEmpty()) {
      return status.equals("200") && whole ? Optional.empty() : Optional.of("no terminal line " + seen);
    }
    String line = terminal.getFirst();
    String named = WrittenLine.statusNamed(line)
        .orElse("nothing");
    boolean agrees = named.equals(status) && (WrittenLine.cut(line) ? !whole : status.equals("nothing") || whole || !named.equals("200"));
    return agrees ? Optional.empty() : Optional.of("line names " + named + " " + seen);
  }

  private static String racedRound(ExchangeRacingTheClose kind, List<String> diagnostics, long closeAfter) throws Exception {
    CountDownLatch reached = new CountDownLatch(1);
    ByteArrayOutputStream received = new ByteArrayOutputStream();
    try (RacedOrigin origin = RacedOrigin.start(kind == ExchangeRacingTheClose.ORIGIN_ANSWERS_FORWARD ? EVENT_MILLIS : 0, reached)) {
      SandboxProxyServer proxy = ProxyConnector.TCP.start(
          null, rulesFor(kind), askFor(kind, reached), diagnostics::add, resolverFor(kind, reached, origin.port())
      );
      try (Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())) {
        client.setSoTimeout(CLIENT_READ_MILLIS);
        OutputStream out = client.getOutputStream();
        out.write(requestFor(kind)
            .getBytes(StandardCharsets.US_ASCII));
        out.flush();
        final Thread uploader = kind == ExchangeRacingTheClose.UPLOAD_FORWARD ? Thread.ofPlatform()
            .daemon()
            .start(() -> upload(out)) : null;
        final Thread reader = Thread.ofPlatform()
            .daemon()
            .start(() -> read(client, received, kind.tunnel()));
        if (!kind.decidedByRule()) {
          reached.await(REACHED_SECONDS, TimeUnit.SECONDS);
        }
        Thread.sleep(closeAfter);
        proxy.close();
        reader.join(READER_JOIN_MILLIS);
        if (uploader != null) {
          uploader.interrupt();
          uploader.join(READER_JOIN_MILLIS);
        }
      } finally {
        proxy.close();
      }
    }
    synchronized (received) {
      return received.toString(StandardCharsets.ISO_8859_1)
          .strip();
    }
  }

  private static List<NetworkRule> rulesFor(ExchangeRacingTheClose kind) {
    if (kind.asks()) {
      return List.of();
    }
    return kind.decidedByRule() ? List.of(NetworkRule.denyAll("nothing leaves")) : List.of(NetworkRule.allowHost("*", "every host"));
  }

  private static Optional<NetworkAskHandler> askFor(ExchangeRacingTheClose kind, CountDownLatch reached) {
    if (!kind.asks()) {
      return Optional.empty();
    }
    return Optional.of(request -> {
      CompletableFuture<Decision> answer = new CompletableFuture<>();
      reached.countDown();
      LATER.schedule(() -> answer.complete(kind.allowed() ? Decision.ALLOW : Decision.DENY), EVENT_MILLIS, TimeUnit.MILLISECONDS);
      return answer;
    });
  }

  private static SocketAddressResolver resolverFor(ExchangeRacingTheClose kind, CountDownLatch reached, int originPort) {
    return (host, port, context, promise) -> {
      if (!kind.originMarksTheEvent()) {
        reached.countDown();
      }
      LATER.schedule(() -> {
        if (kind.lookupFails()) {
          promise.failed(new UnknownHostException(host));
        } else {
          promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), originPort)));
        }
      }, kind.looksUp() ? EVENT_MILLIS : 0, TimeUnit.MILLISECONDS);
    };
  }

  private static String requestFor(ExchangeRacingTheClose kind) {
    if (kind.tunnel()) {
      return "CONNECT held.example:443 HTTP/1.1\r\nHost: held.example:443\r\n\r\n";
    }
    if (kind == ExchangeRacingTheClose.UPLOAD_FORWARD) {
      return "POST http://held.example/ HTTP/1.1\r\nHost: held.example\r\nContent-Length: 400000\r\n\r\n";
    }
    return "GET http://held.example/ HTTP/1.1\r\nHost: held.example\r\nConnection: close\r\n\r\n";
  }

  private static void upload(OutputStream out) {
    byte[] part = new byte[UPLOAD_PART_BYTES];
    try {
      for (int sent = 0; sent < UPLOAD_PARTS; sent++) {
        out.write(part);
        out.flush();
        Thread.sleep(1);
      }
    } catch (IOException | InterruptedException ended) {
      return;
    }
  }

  private static void read(Socket client, ByteArrayOutputStream received, boolean headAlone) {
    readUntil(client, received, headAlone);
  }

  private static void readUntil(Socket client, ByteArrayOutputStream received, boolean headAlone) {
    byte[] buffer = new byte[8192];
    try {
      InputStream in = client.getInputStream();
      int read = in.read(buffer);
      while (read >= 0) {
        synchronized (received) {
          received.write(buffer, 0, read);
          if (headAlone && received.toString(StandardCharsets.ISO_8859_1)
              .contains("\r\n\r\n")) {
            return;
          }
        }
        read = in.read(buffer);
      }
    } catch (IOException ended) {
      return;
    }
  }
}
