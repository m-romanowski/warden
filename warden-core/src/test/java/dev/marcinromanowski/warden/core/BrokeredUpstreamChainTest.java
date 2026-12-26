package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredRequest;
import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import org.eclipse.jetty.http.HttpException;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.server.LocalConnector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredUpstreamChainTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String MARKER = "marker-5c1d";
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + "/v1/responses";
  private static final int MIB = 1024 * 1024;
  private static final long WAIT_SECONDS = 10;

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();
  private final AtomicInteger asked = new AtomicInteger();
  private final List<String> lookedUp = new CopyOnWriteArrayList<>();

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @Test
  void refusesAnUnboundInvalidHostOnTheForwardPathBeforeAnyDecisionAskOrLookup() throws Exception {
    BrokeredChain chain = askingChain(List.of(upstream(ScriptedHook.answering(200, "ok"))));

    HttpTester.Response reserved = chain.send(get("http://unbound.broker.invalid/v1/x", "unbound.broker.invalid"));
    final int askedForReserved = asked.get();
    final List<String> lookedUpForReserved = List.copyOf(lookedUp);
    chain.send(get("http://ordinary.example/v1/x", "ordinary.example"));

    assertThat(reserved.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(askedForReserved)
        .isZero();
    assertThat(lookedUpForReserved)
        .isEmpty();
    assertThat(asked.get())
        .isOne();
    assertThat(chain.awaitExchangeLines(2))
        .contains("HTTP GET http://unbound.broker.invalid/v1/x refused=403 a reserved name no brokered upstream binds");
  }

  @Test
  void refusesaTunnelToaBoundAndAnUnboundInvalidHostAndKeepsAnAllowedTunnel() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "ok");
    RecordingUpstream origin = RecordingUpstream.start();
    opened.add(origin);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)))
        .withRules(List.of(NetworkRule.allowHost("upstream.example", "the recording upstream")))
        .withAsk(request -> {
          asked.incrementAndGet();
          return CompletableFuture.completedFuture(Decision.ALLOW);
        }, BrokeredChainSettings.EVERY_HOST_ON_LOOPBACK));

    HttpTester.Response bound = chain.sendHead("CONNECT " + SENTINEL + ":443 HTTP/1.1\r\nHost: " + SENTINEL + ":443\r\n\r\n");
    HttpTester.Response unbound = chain.sendHead("CONNECT x.invalid:80 HTTP/1.1\r\nHost: x.invalid:80\r\n\r\n");
    HttpTester.Response allowed = chain.sendHead("CONNECT upstream.example:" + origin.port() + " HTTP/1.1\r\nHost: upstream.example:"
        + origin.port() + "\r\n\r\n");

    assertThat(List.of(bound.getStatus(), unbound.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(allowed.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(hook.calls())
        .isZero();
    assertThat(asked.get())
        .isZero();
    assertThat(chain.awaitExchangeLines(3))
        .contains(
            "CONNECT " + SENTINEL + ":443 refused=403 a reserved name is brokered over plain http only",
            "CONNECT x.invalid:80 refused=403 a reserved name is brokered over plain http only"
        );
  }

  @Test
  void refusesAnInvalidHostOnTheProxysOwnPortWithTheReservedLineOnBothPaths() throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "broker-test", lines::add);
    opened.add(proxy);
    int port = proxy.port();

    String forward = exchangeOverSocket(port, "GET http://x.invalid:" + port + "/ HTTP/1.1\r\nHost: x.invalid:" + port
        + "\r\nConnection: close\r\n\r\n");
    String tunnel = exchangeOverSocket(port, "CONNECT x.invalid:" + port + " HTTP/1.1\r\nHost: x.invalid:" + port + "\r\n\r\n");

    assertThat(List.of(forward, tunnel))
        .allMatch(answer -> answer.startsWith("HTTP/1.1 403 "));
    assertThat(awaitLines(lines, 4))
        .contains(
            "HTTP GET http://x.invalid:" + port + "/ refused=403 a reserved name no brokered upstream binds",
            "CONNECT x.invalid:" + port + " refused=403 a reserved name is brokered over plain http only"
        );
  }

  @Test
  void brokersAnAbsoluteFormPostWithTheMatchedStringsAndNoLookupOrAsk() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES.withQuery())));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses?stream=true HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n");

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(response.getContent())
        .isEqualTo("brokered");
    assertThat(hook.requests())
        .singleElement()
        .satisfies(request -> {
          assertThat(List.of(request.method(), request.path()))
              .containsExactly("POST", "/v1/responses");
          assertThat(request.query())
              .contains("stream=true");
          assertThat(request.bodyLength())
              .isEqualTo(OptionalLong.of(0));
          assertThat(request.headers()
              .firstValue("content-type"))
              .contains("application/json");
        });
    assertThat(asked.get())
        .isZero();
    assertThat(lookedUp)
        .isEmpty();
    assertThat(chain.awaitExchangeLines(1))
        .containsExactly(SUBJECT + " brokered");
  }

  @Test
  void brokersAnOriginFormRequestNamingTheSentinelInItsHostField() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send("POST /v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: 0\r\n\r\n");

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(hook.requests())
        .singleElement()
        .satisfies(request -> assertThat(List.of(request.method(), request.path()))
            .containsExactly("POST", "/v1/responses"));
    assertThat(asked.get())
        .isZero();
    assertThat(chain.awaitExchangeLines(1))
        .containsExactly(SUBJECT + " brokered");
  }

  @Test
  void refusesEachRequestaCheckRefusesWithThatChecksLineAndNoHookCall() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response https = chain.send(post("https://" + SENTINEL + "/v1/responses"));
    HttpTester.Response port = chain.send("POST http://" + SENTINEL + ":8080/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + ":8080\r\nContent-Length: 0\r\n\r\n");
    HttpTester.Response method = chain.send("GET http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\n\r\n");
    HttpTester.Response query = chain.send(post("http://" + SENTINEL + "/v1/responses?x=1"));
    HttpTester.Response mismatch = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: elsewhere.example\r\n"
        + "Content-Length: 0\r\n\r\n");

    assertThat(List.of(https.getStatus(), port.getStatus(), method.getStatus(), query.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(mismatch.getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(hook.calls())
        .isZero();
    assertThat(chain.awaitExchangeLines(4))
        .contains(
            "HTTP POST https://" + SENTINEL + "/v1/responses refused=403 a sentinel is brokered over plain http only",
            "HTTP POST http://" + SENTINEL + ":8080/v1/responses refused=403 a sentinel is reached on port 80 only",
            "HTTP GET http://" + SENTINEL + "/v1/responses refused=403 no brokered route matches",
            SUBJECT + " refused=403 no brokered route matches"
        );
  }

  @Test
  void brokersaSchemeSpelledInUpperCase() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send(post("HTTP://" + SENTINEL + "/v1/responses"));

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(hook.calls())
        .isOne();
  }

  @Test
  void refusesAnUpgradeWith501AndNoHookCall() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n");

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.NOT_IMPLEMENTED_501);
    assertThat(hook.calls())
        .isZero();
    assertThat(chain.awaitExchangeLines(1))
        .containsExactly(SUBJECT + " refused=501 a brokered upstream does not upgrade");
  }

  @ParameterizedTest
  @ValueSource(strings = {"Expect", "expect", "EXPECT"})
  void dropsHopByHopAndFramingRequestFieldsAndMergesNamesThatDifferInCase(String expect) throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\n"
        + expect + ": 100-continue\r\nAuthorization: Bearer placeholder\r\nCookie: c=1\r\nX-Custom: kept\r\nX-A: 1\r\nx-a: 2\r\n"
        + "Keep-Alive: timeout=5\r\nProxy-Authorization: Basic cA==\r\nProxy-Connection: keep-alive\r\nTE: trailers\r\n"
        + "Connection: TE, X-Hop\r\nX-Hop: dropped\r\nContent-Length: 0\r\n\r\n");

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    HttpHeaders received = hook.requests()
        .getFirst()
        .headers();
    assertThat(received.map())
        .containsOnlyKeys("Authorization", "Cookie", "X-Custom", "X-A")
        .containsEntry("X-A", List.of("1", "2"));
  }

  @Test
  void refusesaFieldValueHoldingDel() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nX-Bad: a" + (char) 0x7f + "b\r\nContent-Length: 0\r\n\r\n");

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.BAD_REQUEST_400);
    assertThat(hook.calls())
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(ints = {0x7f, 0x01, 0x20ac, 0x85, 0x0a})
  void findsEveryValueaJdkRequestBuilderRefuses(int character) {
    String value = "a" + Character.toString(character) + "b";
    assertThat(BrokeredFields.unsendable(HttpHeaders.of(Map.of("X-Field", List.of(value)), (name, given) -> true)))
        .isTrue();
  }

  @Test
  void handsTheHookOnlyValuesaJdkRequestBuilderAccepts() throws Exception {
    ScriptedHook hook = new ScriptedHook(request -> {
      HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("http://upstream.test/"));
      request.headers()
          .map()
          .forEach((name, values) -> values.forEach(value -> builder.header(name, value)));
      builder.build();
      return CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of(), "built"));
    });
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nX-Name: café\r\nX-Tab: a\tb\r\nAuthorization: Bearer placeholder\r\nContent-Length: 0\r\n\r\n");

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(hook.requests()
        .getFirst()
        .headers()
        .firstValue("x-name"))
        .contains("café");
    assertThat(BrokeredFields.unsendable(HttpHeaders.of(Map.of("X", List.of("café", "a\tb")), (name, given) -> true)))
        .isFalse();
  }

  @Test
  void answersAnExpectedContinueWith100AndThenTheHooksAnswer() throws Exception {
    BodyCollector collector = new BodyCollector();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      return collector.body()
          .thenApply(bytes -> ScriptedHook.response(200, Map.of(), "read " + bytes.length));
    });
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)))
        .withSockets());
    byte[] body = new byte[200 * 1024];

    try (Socket socket = chain.socket()) {
      BrokeredChain.write(socket, "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
          + "\r\nExpect: 100-continue\r\nContent-Length: " + body.length + "\r\n\r\n");
      HttpTester.Input input = HttpTester.from(socket.getInputStream());
      HttpTester.Response interim = HttpTester.parseResponse(input);
      socket.getOutputStream()
          .write(body);
      HttpTester.Response answer = HttpTester.parseResponse(input);

      assertThat(interim.getStatus())
          .isEqualTo(HttpStatus.CONTINUE_100);
      assertThat(answer.getStatus())
          .isEqualTo(HttpStatus.OK_200);
      assertThat(answer.getContent())
          .isEqualTo("read " + body.length);
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void carriesaMebibyteEachWayUnchangedInLockStepBatches(boolean chunked) throws Exception {
    byte[] sent = new byte[MIB];
    Random random = new Random(7);
    random.nextBytes(sent);
    BodyCollector collector = new BodyCollector();
    List<BatchPublisher> answers = new CopyOnWriteArrayList<>();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      return collector.body()
          .thenApply(bytes -> {
            BatchPublisher publisher = BatchPublisher.of(slices(bytes, 64 * 1024));
            answers.add(publisher);
            return BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), publisher);
          });
    });
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)))
        .withSockets());

    byte[] received;
    try (Socket socket = chain.socket()) {
      String head = "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\nConnection: close\r\n"
          + (chunked ? "Transfer-Encoding: chunked\r\n\r\n" : "Content-Length: " + sent.length + "\r\n\r\n");
      BrokeredChain.write(socket, head);
      socket.getOutputStream()
          .write(chunked ? chunkedBody(sent) : sent);
      HttpTester.Response response = HttpTester.parseResponse(HttpTester.from(socket.getInputStream()));
      received = response.getContentBytes();
    }

    assertThat(sha256(collector.body()
        .get(WAIT_SECONDS, TimeUnit.SECONDS)))
        .isEqualTo(sha256(sent));
    assertThat(sha256(received))
        .isEqualTo(sha256(sent));
    assertThat(answers.getFirst()
        .mostOutstanding())
        .isOne();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void handsTheHookEveryUploadByteAfterItsAnswerHeadWentOutBeforeTheUploadEnded(boolean chunked) throws Exception {
    byte[] sent = new byte[MIB];
    Random random = new Random(11);
    random.nextBytes(sent);
    BatchPublisher answer = BatchPublisher.silentAfter("head\n".getBytes(StandardCharsets.UTF_8));
    BodyCollector collector = BodyCollector.gated(answer.firstRequest());
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      collector.body()
          .thenAccept(bytes -> answer.finish(digest(bytes)));
      return CompletableFuture.completedFuture(BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), answer));
    });
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)))
        .withSockets());

    HttpTester.Response response;
    try (Socket socket = chain.socket()) {
      String head = "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\n"
          + (chunked ? "Transfer-Encoding: chunked\r\n\r\n" : "Content-Length: " + sent.length + "\r\n\r\n");
      BrokeredChain.write(socket, head);
      socket.getOutputStream()
          .write(chunked ? chunkedBody(sent) : sent);
      response = HttpTester.parseResponse(HttpTester.from(socket.getInputStream()));
    }

    assertThat(response.getContent())
        .isEqualTo("head\n" + sha256(sent));
    assertThat(response.get("Connection"))
        .isEqualTo("close");
    assertThat(sha256(collector.body()
        .get(WAIT_SECONDS, TimeUnit.SECONDS)))
        .isEqualTo(sha256(sent));
  }

  @Test
  void keepsAtMostOneBatchOutstandingBeforeItsWriteCompletes() throws Exception {
    byte[][] batches = new byte[50][];
    for (int index = 0; index < batches.length; index++) {
      String batch = "batch " + index + "\n";
      batches[index] = batch.getBytes(StandardCharsets.UTF_8);
    }
    BatchPublisher publisher = BatchPublisher.of(batches);
    ScriptedHook hook = new ScriptedHook(request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), publisher)));
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send(post("http://" + SENTINEL + "/v1/responses"));

    assertThat(response.getContent())
        .startsWith("batch 0\n")
        .endsWith("batch 49\n");
    assertThat(publisher.mostOutstanding())
        .isOne();
  }

  @ParameterizedTest
  @ValueSource(strings = {"Set-Cookie", "Set-Cookie2", "Authentication-Info", "Proxy-Authentication-Info"})
  void stripsEachCredentialBearingResponseFieldInEverySpellingUnlessKept(String field) throws Exception {
    List<String> spellings = List.of(field, field.toLowerCase(Locale.ROOT), mixedCase(field));
    for (String spelling : spellings) {
      ScriptedHook answering = new ScriptedHook(request -> CompletableFuture.completedFuture(
          ScriptedHook.response(200, Map.of(spelling, List.of("sent=" + MARKER), "X-Control", List.of("arrives")), "ok")));
      BrokeredChain stripping = askingChain(List.of(upstream(answering)));
      BrokeredChain keeping = askingChain(List.of(BrokeredUpstream.sentinel(SENTINEL, answering, RESPONSES)
          .keepingResponseField(field)));

      HttpTester.Response stripped = stripping.send(post("http://" + SENTINEL + "/v1/responses"));
      HttpTester.Response kept = keeping.send(post("http://" + SENTINEL + "/v1/responses"));

      assertThat(stripped.get(field))
          .isNull();
      assertThat(stripped.get("X-Control"))
          .isEqualTo("arrives");
      assertThat(kept.get(field))
          .isEqualTo("sent=" + MARKER);
    }
  }

  @Test
  void dropsHopByHopAndFramingResponseFieldsAndAddsNoViaOrForwarded() throws Exception {
    Map<String, List<String>> fields = Map.of(
        "Connection", List.of("X-Hop"), "X-Hop", List.of("dropped"), "Keep-Alive", List.of("timeout=5"),
        "Proxy-Connection", List.of("keep-alive"), "TE", List.of("trailers"), "Trailer", List.of("X-T"),
        "Transfer-Encoding", List.of("gzip"), "Upgrade", List.of("h2c"), "Content-Length", List.of("999"),
        "X-Control", List.of("arrives")
    );
    ScriptedHook hook = new ScriptedHook(request -> CompletableFuture.completedFuture(ScriptedHook.response(200, fields, "body")));
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send(post("http://" + SENTINEL + "/v1/responses"));

    assertThat(response.getContent())
        .isEqualTo("body");
    assertThat(response.stream()
        .map(HttpField::getLowerCaseName)
        .toList())
        .doesNotContain("x-hop", "keep-alive", "proxy-connection", "te", "trailer", "upgrade", "via", "forwarded", "content-length")
        .contains("x-control");
    assertThat(response.getValuesList("Transfer-Encoding"))
        .containsExactly("chunked");
  }

  @ParameterizedTest
  @ValueSource(strings = {"handle", "null", "stage", "error", "http", "field", "upload"})
  void answersEveryHookFailureBeforeTheHeadWith502AndKeepsItsTextOutOfEveryLine(String failure) throws Exception {
    ScriptedHook hook = new ScriptedHook(failing(failure));
    PrintStream stderr = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    List<String> lines;
    HttpTester.Response response;
    BrokeredChain chain = askingChain(List.of(upstream(hook)));
    try {
      response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: 5\r\n"
          + "\r\nhello");
      lines = chain.awaitExchangeLines(2);
    } finally {
      System.setErr(stderr);
    }

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.BAD_GATEWAY_502);
    assertThat(response.getContent())
        .doesNotContain(MARKER);
    assertThat(lines)
        .containsExactly(SUBJECT + " brokered", SUBJECT + " refused=502 the brokered answer failed");
    assertThat(chain.errorExceptions())
        .allMatch(seen -> !String.valueOf(seen)
            .contains(MARKER));
    assertThat(captured.toString(StandardCharsets.UTF_8))
        .doesNotContain(MARKER)
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"subscribe", "request"})
  void cutsTheAnswerWhenTheHookFailsAfterItsHead(String failure) throws Exception {
    Flow.Publisher<List<ByteBuffer>> body = failure.equals("subscribe") ? subscriber -> {
      throw new IllegalStateException(MARKER);
    } : subscriber -> subscriber.onSubscribe(new Flow.Subscription() {
      @Override
      public void request(long more) {
        throw new IllegalStateException(MARKER);
      }

      @Override
      public void cancel() {
        return;
      }
    });
    ScriptedHook hook = new ScriptedHook(request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body)));
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    LocalConnector.LocalEndPoint endPoint = chain.open(post("http://" + SENTINEL + "/v1/responses"));
    endPoint.waitUntilClosedOrIdleFor(WAIT_SECONDS, TimeUnit.SECONDS);
    String answered = endPoint.takeOutputString();

    assertThat(answered)
        .startsWith("HTTP/1.1 200 ")
        .doesNotContain(MARKER);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " failed-after-head 200 the brokered answer stopped");
    assertThat(chain.errorExceptions())
        .allMatch(seen -> !String.valueOf(seen)
            .contains(MARKER));
  }

  @Test
  void runsEveryHookCallbackOnTheAnswerPathOnaBrokeredVirtualThread() throws Exception {
    RecordingFuture future = new RecordingFuture(true);
    BatchPublisher body = BatchPublisher.of("a".getBytes(StandardCharsets.UTF_8), "b".getBytes(StandardCharsets.UTF_8));
    BodyCollector collector = new BodyCollector();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      collector.body()
          .thenRun(() -> future.complete(BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body)));
      return future;
    });
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: 5\r\n\r\nhello");

    assertThat(response.getContent())
        .isEqualTo("ab");
    List<Thread> hookCode = new ArrayList<>(hook.threads());
    hookCode.addAll(future.hookThreads());
    hookCode.addAll(body.threads());
    hookCode.addAll(collector.threads());
    assertThat(hookCode)
        .isNotEmpty()
        .allMatch(BrokeredUpstreamChainTest::brokered);
  }

  @Test
  void runsTheCancelOfaHookFutureSubclassOnaBrokeredThreadOnTheCloseAndDeparturePaths() throws Exception {
    RecordingFuture closed = new RecordingFuture(true);
    RecordingFuture departed = new RecordingFuture(true);
    ScriptedHook closingHook = new ScriptedHook(request -> closed);
    ScriptedHook leavingHook = new ScriptedHook(request -> {
      request.body()
          .subscribe(new BodyCollector());
      return departed;
    });
    BrokeredUpstream closing = BrokeredUpstream.sentinel(SENTINEL, closingHook, RESPONSES);
    BrokeredUpstream leaving = BrokeredUpstream.sentinel("leave.broker.invalid", leavingHook, RESPONSES);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(closing, leaving))
        .withSockets());

    Socket leaver = chain.socket();
    BrokeredChain.write(leaver, "POST http://leave.broker.invalid/v1/responses HTTP/1.1\r\nHost: leave.broker.invalid\r\n"
        + "Content-Length: 10\r\n\r\nhello");
    awaitCalls(leavingHook);
    leaver.close();
    final String departure = cancelState("departure", leavingHook, departed, chain);
    Socket waiting = chain.socket();
    opened.add(waiting);
    BrokeredChain.write(waiting, post("http://" + SENTINEL + "/v1/responses"));
    awaitCalls(closingHook);
    chain.close();
    String close = cancelState("close", closingHook, closed, chain);

    assertThat(List.of(departure, close))
        .allSatisfy(state -> assertThat(state)
            .matches("(?s)[a-z]+ calls=1 cancelledOn=\\[warden-brokered-exchange-[0-9]+/virtual] lines=.*"));
  }

  private static void awaitCalls(ScriptedHook hook) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (hook.calls() < 1 && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }
  }

  private static String cancelState(String path, ScriptedHook hook, RecordingFuture future, BrokeredChain chain)
      throws InterruptedException {
    future.cancelCalled()
        .await(WAIT_SECONDS, TimeUnit.SECONDS);
    List<String> threads = future.cancelThreads()
        .stream()
        .map(thread -> thread.getName() + (thread.isVirtual() ? "/virtual" : "/platform"))
        .toList();
    return path + " calls=" + hook.calls() + " cancelledOn=" + threads + " lines=" + chain.lines();
  }

  @Test
  void releasesTheLiveCallOfaHookThatKeepsItsUploadSubscriptionWithoutDemand() throws Exception {
    CompletableFuture<BrokeredResponse> answer = new CompletableFuture<>();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(new Flow.Subscriber<>() {
            @Override
            public void onSubscribe(Flow.Subscription subscription) {
              subscription.request(1);
            }

            @Override
            public void onNext(ByteBuffer buffer) {
              answer.complete(ScriptedHook.response(200, Map.of(), "short"));
            }

            @Override
            public void onError(Throwable failure) {
              return;
            }

            @Override
            public void onComplete() {
              return;
            }
          });
      return answer;
    });
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)))
        .withSockets());

    HttpTester.Response response;
    try (Socket socket = chain.socket()) {
      BrokeredChain.write(socket, "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: "
          + MIB + "\r\n\r\n");
      socket.getOutputStream()
          .write(new byte[64 * 1024]);
      response = HttpTester.parseResponse(HttpTester.from(socket.getInputStream()));
    }

    assertThat(response.getContent())
        .isEqualTo("short");
    assertThat(awaitReleased(chain))
        .isEqualTo("live=0 alive=[]");
  }

  @Test
  void cancelsTheBodyOfaBodilessAnswerWhenTheProxyClosesAtItsHead() throws Exception {
    CountDownLatch pausedAtDone = new CountDownLatch(1);
    BatchPublisher body = BatchPublisher.of("never".getBytes(StandardCharsets.UTF_8));
    ScriptedHook hook = new ScriptedHook(request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(204, HttpHeaders.of(Map.of(), (name, value) -> true), body)));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)))
        .withDecisionPause(state -> {
          if (state == BrokeredState.DONE) {
            pausedAtDone.countDown();
            pauseFor(300);
          }
        }));

    chain.open(post("http://" + SENTINEL + "/v1/responses"));
    assertThat(pausedAtDone.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    chain.close();

    assertThat(body.cancellation()
        .await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void answers413ToaChunkedBodyPastTheLimitWhoseDecisionLandsBeforeTheHeadIsWritten() throws Exception {
    BodyCollector collector = new BodyCollector();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      return CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of(), "too early"));
    });
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)
            .withRequestBodyLimit(1024)))
        .withDecisionPause(state -> {
          if (state == BrokeredState.HEAD) {
            pauseFor(300);
          }
        }));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nTransfer-Encoding: chunked\r\n\r\n" + "1000\r\n" + "x".repeat(4096) + "\r\n0\r\n\r\n");

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE_413);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " refused=413 the request body is above the brokered limit");
  }

  @Test
  void countsaDiscardThreadStuckInHookCodeAgainstTheLiveCallLimit() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch subscribing = new CountDownLatch(1);
    RecordingFuture late = new RecordingFuture(false);
    Flow.Publisher<List<ByteBuffer>> blocking = subscriber -> {
      subscribing.countDown();
      try {
        release.await();
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      subscriber.onSubscribe(BrokeredDiscard.unrequested());
    };
    ScriptedHook hook = new ScriptedHook(request -> request.path()
        .equals("/v1/responses") ? late : CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of(), "free")));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES,
            BrokeredRoute.exact("POST", "/v1/next"))
        .withLiveCallLimit(1)
        .withAnswerTimeout(Duration.ofSeconds(1)))));
    try {
      final HttpTester.Response timedOut = chain.send(post("http://" + SENTINEL + "/v1/responses"));
      final String afterTimeout = awaitReleased(chain);
      late.complete(BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), blocking));
      assertThat(subscribing.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      HttpTester.Response whileStuck = chain.send(post("http://" + SENTINEL + "/v1/next"));
      release.countDown();
      String released = awaitReleased(chain);
      HttpTester.Response afterRelease = chain.send(post("http://" + SENTINEL + "/v1/next"));

      assertThat(List.of(timedOut.getStatus(), whileStuck.getStatus(), afterRelease.getStatus()))
          .containsExactly(HttpStatus.GATEWAY_TIMEOUT_504, HttpStatus.SERVICE_UNAVAILABLE_503, HttpStatus.OK_200);
      assertThat(List.of(afterTimeout, released))
          .containsOnly("live=0 alive=[]");
    } finally {
      release.countDown();
    }
  }

  @Test
  void countsaCancelThatArrivesOnAnotherThreadAndBlocksInHookCodeAgainstTheLiveCallLimit() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch cancelling = new CountDownLatch(1);
    RecordingFuture late = new RecordingFuture(false);
    Flow.Publisher<List<ByteBuffer>> cancelBlocks = subscriber -> CompletableFuture.runAsync(() -> subscriber.onSubscribe(
        new Flow.Subscription() {
          @Override
          public void request(long more) {
            return;
          }

          @Override
          public void cancel() {
            cancelling.countDown();
            awaitQuietly(release);
          }
        }));
    BrokeredChain chain = limitedChain(request -> late);
    try {
      final HttpTester.Response timedOut = chain.send(post("http://" + SENTINEL + "/v1/responses"));
      final String afterTimeout = awaitReleased(chain);
      late.complete(BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), cancelBlocks));
      cancelling.await(WAIT_SECONDS, TimeUnit.SECONDS);
      String stuck = awaitAlive(chain, "discard");
      HttpTester.Response whileStuck = chain.send(post("http://" + SENTINEL + "/v1/next"));
      release.countDown();
      String released = awaitReleased(chain);

      assertThat(List.of(timedOut.getStatus(), whileStuck.getStatus()))
          .containsExactly(HttpStatus.GATEWAY_TIMEOUT_504, HttpStatus.SERVICE_UNAVAILABLE_503);
      assertThat(List.of(afterTimeout, stuck, released))
          .containsExactly("live=0 alive=[]", "live=1 alive=[discard]", "live=0 alive=[]");
    } finally {
      release.countDown();
    }
  }

  @Test
  void countsaSecondUploadSubscribersRefusalThatBlocksInHookCodeAgainstTheLiveCallLimit() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    BrokeredChain chain = limitedChain(request -> {
      request.body()
          .subscribe(new BodyCollector());
      request.body()
          .subscribe(blockingSubscriber(release));
      return CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of(), "answered"));
    });
    try {
      HttpTester.Response answered = chain.send(post("http://" + SENTINEL + "/v1/responses"));
      String stuck = awaitAlive(chain, "refusal");
      HttpTester.Response whileStuck = chain.send(post("http://" + SENTINEL + "/v1/next"));
      release.countDown();
      String released = awaitReleased(chain);

      assertThat(List.of(answered.getStatus(), whileStuck.getStatus()))
          .containsExactly(HttpStatus.OK_200, HttpStatus.SERVICE_UNAVAILABLE_503);
      assertThat(List.of(stuck, released))
          .containsExactly("live=1 alive=[refusal]", "live=0 alive=[]");
    } finally {
      release.countDown();
    }
  }

  @Test
  void countsAnUploadSubscribedAfterItsExchangeEndedThatBlocksInHookCodeAgainstTheLiveCallLimit() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    AtomicReference<Flow.Publisher<ByteBuffer>> kept = new AtomicReference<>();
    BrokeredChain chain = limitedChain(request -> {
      kept.compareAndSet(null, request.body());
      return CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of(), "answered"));
    });
    try {
      HttpTester.Response answered = chain.send(post("http://" + SENTINEL + "/v1/responses"));
      final String afterAnswer = awaitReleased(chain);
      kept.get()
          .subscribe(blockingSubscriber(release));
      String stuck = awaitAlive(chain, "upload");
      HttpTester.Response whileStuck = chain.send(post("http://" + SENTINEL + "/v1/next"));
      release.countDown();
      String released = awaitReleased(chain);

      assertThat(List.of(answered.getStatus(), whileStuck.getStatus()))
          .containsExactly(HttpStatus.OK_200, HttpStatus.SERVICE_UNAVAILABLE_503);
      assertThat(List.of(afterAnswer, stuck, released))
          .containsExactly("live=0 alive=[]", "live=1 alive=[upload]", "live=0 alive=[]");
    } finally {
      release.countDown();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {204, 200})
  void answers413ToAnUploadPastTheLimitThatDecidesWhileTheHeadWaitsForTheLock(int status) throws Exception {
    CompletableFuture<BrokeredResponse> answer = new CompletableFuture<>();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(new Flow.Subscriber<>() {
            @Override
            public void onSubscribe(Flow.Subscription subscription) {
              subscription.request(Long.MAX_VALUE);
            }

            @Override
            public void onNext(ByteBuffer buffer) {
              answer.complete(ScriptedHook.response(status, Map.of(), status == 204 ? "" : "early"));
            }

            @Override
            public void onError(Throwable failure) {
              return;
            }

            @Override
            public void onComplete() {
              return;
            }
          });
      return answer;
    });
    CountDownLatch headReached = new CountDownLatch(1);
    CountDownLatch uploadDecides = new CountDownLatch(1);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)
            .withRequestBodyLimit(1024)))
        .withSockets()
        .withDecisionPause(state -> {
          if (state == BrokeredState.HEAD) {
            headReached.countDown();
            awaitQuietly(uploadDecides);
          } else if (state == BrokeredState.TOO_LARGE) {
            uploadDecides.countDown();
            pauseFor(300);
          }
        }));

    int answered;
    try (Socket socket = chain.socket()) {
      BrokeredChain.write(socket, "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
          + "\r\nTransfer-Encoding: chunked\r\n\r\n3e8\r\n" + "x".repeat(1000) + "\r\n");
      assertThat(headReached.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      BrokeredChain.write(socket, "3e8\r\n" + "y".repeat(1000) + "\r\n0\r\n\r\n");
      answered = statusOf(socket);
    }

    assertThat(answered)
        .isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE_413);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " refused=413 the request body is above the brokered limit");
  }

  private BrokeredChain limitedChain(Function<BrokeredRequest, CompletableFuture<BrokeredResponse>> first) throws Exception {
    ScriptedHook hook = new ScriptedHook(request -> request.path()
        .equals("/v1/responses") ? first.apply(request)
        : CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of(), "free")));
    return chain(BrokeredChainSettings.of(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES,
            BrokeredRoute.exact("POST", "/v1/next"))
        .withLiveCallLimit(1)
        .withAnswerTimeout(Duration.ofSeconds(1)))));
  }

  private static Flow.Subscriber<ByteBuffer> blockingSubscriber(CountDownLatch release) {
    return new Flow.Subscriber<>() {
      @Override
      public void onSubscribe(Flow.Subscription subscription) {
        awaitQuietly(release);
      }

      @Override
      public void onNext(ByteBuffer buffer) {
        return;
      }

      @Override
      public void onError(Throwable failure) {
        return;
      }

      @Override
      public void onComplete() {
        return;
      }
    };
  }

  private static void awaitQuietly(CountDownLatch release) {
    try {
      release.await(WAIT_SECONDS, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static int statusOf(Socket socket) {
    try {
      HttpTester.Response response = HttpTester.parseResponse(HttpTester.from(socket.getInputStream()));
      return response == null ? 0 : response.getStatus();
    } catch (IOException unanswered) {
      return 0;
    }
  }

  private static String awaitAlive(BrokeredChain chain, String role) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (!List.of(role)
        .equals(aliveRoles(chain)) && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }
    return "live=" + chain.liveCalls(SENTINEL) + " alive=" + aliveRoles(chain);
  }

  private static List<String> aliveRoles(BrokeredChain chain) {
    return chain.aliveThreads()
        .stream()
        .map(thread -> thread.getName()
            .replaceAll("^warden-brokered-|-[0-9]+$", ""))
        .toList();
  }

  private static String awaitReleased(BrokeredChain chain) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while ((chain.liveCalls(SENTINEL) != 0 || !chain.aliveThreads()
        .isEmpty()) && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }
    return "live=" + chain.liveCalls(SENTINEL) + " alive=" + aliveRoles(chain);
  }

  private static void pauseFor(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  @Test
  void refusesaDeclaredBodyAboveTheLimitAndCutsaChunkedOneAtTheLimit() throws Exception {
    BodyCollector collector = new BodyCollector();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      return collector.body()
          .thenApply(bytes -> ScriptedHook.response(200, Map.of(), "read " + bytes.length));
    });
    BrokeredChain declared = askingChain(List.of(upstream(hook)
        .withRequestBodyLimit(1024)));

    HttpTester.Response tooLong = declared.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: 1025\r\n\r\n" + "x".repeat(1025));
    int callsAfterDeclared = hook.calls();
    HttpTester.Response chunkedTooLong = declared.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nTransfer-Encoding: chunked\r\n\r\n" + "800\r\n" + "x".repeat(2048) + "\r\n0\r\n\r\n");

    assertThat(tooLong.getStatus())
        .isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE_413);
    assertThat(callsAfterDeclared)
        .isZero();
    assertThat(chunkedTooLong.getStatus())
        .isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE_413);
    assertThat(collector.received())
        .isLessThanOrEqualTo(1024);
    assertThat(collector.body())
        .failsWithin(Duration.ofSeconds(5));
  }

  @Test
  void completesAnEmptyDeclaredBodyAtOnce() throws Exception {
    BodyCollector collector = new BodyCollector();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      return collector.body()
          .thenApply(bytes -> ScriptedHook.response(200, Map.of(), "read " + bytes.length));
    });
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send(post("http://" + SENTINEL + "/v1/responses"));

    assertThat(response.getContent())
        .isEqualTo("read 0");
  }

  @Test
  void cancelsTheSentFutureThroughAnsweringAfterTheAnswerTimeout() throws Exception {
    CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent = new CompletableFuture<>();
    ScriptedHook hook = new ScriptedHook(request -> BrokeredResponse.answering(sent));
    BrokeredChain chain = askingChain(List.of(upstream(hook)
        .withAnswerTimeout(Duration.ofSeconds(1))));

    HttpTester.Response response = chain.send(post("http://" + SENTINEL + "/v1/responses"));
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
    while (!sent.isCancelled() && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    assertThat(sent)
        .isCancelled();
  }

  @Test
  void cancelsTheSendThatFollowedaRenewalAfterTheAnswerTimeout() throws Exception {
    CompletableFuture<HttpResponse<Flow.Publisher<List<ByteBuffer>>>> sent = new CompletableFuture<>();
    List<String> sentWith = new CopyOnWriteArrayList<>();
    ScriptedHook hook = new ScriptedHook(request -> BrokeredResponse.answeringAfter(
        CompletableFuture.supplyAsync(() -> MARKER),
        token -> {
          sentWith.add(token);
          return sent;
        }
    ));
    BrokeredChain chain = askingChain(List.of(upstream(hook)
        .withAnswerTimeout(Duration.ofSeconds(1))));

    HttpTester.Response response = chain.send(post("http://" + SENTINEL + "/v1/responses"));
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
    while (!sent.isCancelled() && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    assertThat(sentWith)
        .containsExactly(MARKER);
    assertThat(sent)
        .isCancelled();
  }

  @Test
  void subscribesToaLateAnswersBodyAndCancelsIt() throws Exception {
    RecordingFuture late = new RecordingFuture(false);
    BatchPublisher body = BatchPublisher.silentAfter("first".getBytes(StandardCharsets.UTF_8));
    ScriptedHook hook = new ScriptedHook(request -> late);
    BrokeredChain chain = askingChain(List.of(upstream(hook)
        .withAnswerTimeout(Duration.ofSeconds(1))));

    HttpTester.Response response = chain.send(post("http://" + SENTINEL + "/v1/responses"));
    late.complete(BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body));

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    assertThat(body.cancellation()
        .await(1, TimeUnit.SECONDS))
        .isTrue();
    assertThat(body.subscriptions())
        .isOne();
  }

  @Test
  void holdsTheLiveCallCountWhileaHookSwallowsInterruptsPastIts504AndPastClose() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    ScriptedHook hook = new ScriptedHook(request -> {
      while (release.getCount() > 0) {
        try {
          release.await();
        } catch (InterruptedException swallowed) {
          continue;
        }
      }
      return new CompletableFuture<>();
    });
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)
        .withLiveCallLimit(2)
        .withAnswerTimeout(Duration.ofSeconds(1)))));
    try {
      List<HttpTester.Response> answered = new ArrayList<>();
      for (int call = 0; call < 3; call++) {
        answered.add(chain.send(post("http://" + SENTINEL + "/v1/responses")));
      }
      HttpTester.Response afterTimeouts = chain.send(post("http://" + SENTINEL + "/v1/responses"));

      assertThat(answered)
          .extracting(HttpTester.Response::getStatus)
          .containsExactly(HttpStatus.GATEWAY_TIMEOUT_504, HttpStatus.GATEWAY_TIMEOUT_504, HttpStatus.SERVICE_UNAVAILABLE_503);
      assertThat(afterTimeouts.getStatus())
          .isEqualTo(HttpStatus.SERVICE_UNAVAILABLE_503);
      assertThat(chain.liveCalls(SENTINEL))
          .isEqualTo(2);
      chain.close();
      assertThat(chain.liveCalls(SENTINEL))
          .isEqualTo(2);
    } finally {
      release.countDown();
    }
  }

  @Test
  void answersAnOrdinaryRequestWhileEveryLiveCallOfaSixteenThreadProxyIsBlocked() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch blocked = new CountDownLatch(32);
    ScriptedHook hook = new ScriptedHook(request -> {
      blocked.countDown();
      try {
        release.await();
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      return CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of(), "late"));
    });
    RecordingUpstream origin = RecordingUpstream.start();
    opened.add(origin);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(hook)))
        .withServer(SandboxProxyServer.newServer(16))
        .withRules(List.of(NetworkRule.allowHost("upstream.example", "the recording upstream"))));
    try {
      for (int call = 0; call < 32; call++) {
        chain.open(post("http://" + SENTINEL + "/v1/responses"));
      }
      assertThat(blocked.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();

      HttpTester.Response ordinary = chain.send("GET http://upstream.example:" + origin.port() + "/ HTTP/1.1\r\nHost: upstream.example:"
          + origin.port() + "\r\nConnection: close\r\n\r\n");

      assertThat(ordinary.getStatus())
          .isEqualTo(HttpStatus.OK_200);
    } finally {
      release.countDown();
    }
  }

  @Test
  void keepsTheConnectionForTheNextRequestAfteraHookThatReadItsBody() throws Exception {
    BodyCollector collector = new BodyCollector();
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(collector);
      return collector.body()
          .thenApply(bytes -> ScriptedHook.response(200, Map.of(), "read " + bytes.length));
    });
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    LocalConnector.LocalEndPoint endPoint = chain.open("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: 5\r\n\r\nhello" + get("http://next.example/", "next.example"));
    HttpTester.Response brokered = HttpTester.parseResponse(endPoint.getResponse(false, WAIT_SECONDS, TimeUnit.SECONDS));
    HttpTester.Response next = HttpTester.parseResponse(endPoint.getResponse(false, WAIT_SECONDS, TimeUnit.SECONDS));

    assertThat(brokered.getContent())
        .isEqualTo("read 5");
    assertThat(next)
        .isNotNull();
    assertThat(asked.get())
        .isOne();
  }

  @Test
  void answersaPipelinedAdmittedRequestAndThenRefusesaDotSegmentBehindIt() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, BrokeredRoute.prefix("POST", "/v1/"))));

    LocalConnector.LocalEndPoint endPoint = chain.open(post("http://" + SENTINEL + "/v1/responses")
        + post("http://" + SENTINEL + "/v1/../admin"));
    HttpTester.Response first = HttpTester.parseResponse(endPoint.getResponse(false, WAIT_SECONDS, TimeUnit.SECONDS));
    HttpTester.Response second = HttpTester.parseResponse(endPoint.getResponse(false, WAIT_SECONDS, TimeUnit.SECONDS));

    assertThat(first.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(second.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(hook.calls())
        .isOne();
  }

  @Test
  void closesTheConnectionOnTheHeadOfaHookThatLeftaMebibyteUnread() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "unread");
    BrokeredChain chain = askingChain(List.of(upstream(hook)));

    HttpTester.Response response = chain.send("POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: " + MIB + "\r\n\r\n" + "x".repeat(MIB));

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(response.get("Connection"))
        .isEqualTo("close");
  }

  @ParameterizedTest
  @ValueSource(strings = {"HEAD", "204", "304"})
  void writesNoBodyForHeadOr204Or304AndCancelsTheBodysSubscription(String shape) throws Exception {
    BatchPublisher body = BatchPublisher.of("never".getBytes(StandardCharsets.UTF_8));
    int status = shape.equals("HEAD") ? 200 : Integer.parseInt(shape);
    ScriptedHook hook = new ScriptedHook(request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(status, HttpHeaders.of(Map.of(), (name, value) -> true), body)));
    String method = shape.equals("HEAD") ? "HEAD" : "POST";
    BrokeredChain chain = askingChain(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, BrokeredRoute.exact(method, "/v1/responses"))));

    LocalConnector.LocalEndPoint endPoint = chain.open(method + " http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    endPoint.waitUntilClosedOrIdleFor(WAIT_SECONDS, TimeUnit.SECONDS);
    String answered = endPoint.takeOutputString();

    assertThat(answered)
        .startsWith("HTTP/1.1 " + status + " ")
        .doesNotContain("never");
    assertThat(body.cancellation()
        .await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void keepsaMarkerInTheQueryAndTheAuthorizationFieldOutOfEveryLineAndHandsItToTheHook() throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "brokered");
    BrokeredChain chain = askingChain(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES.withQuery())));

    chain.send("POST http://" + SENTINEL + "/v1/responses?key=" + MARKER + " HTTP/1.1\r\nHost: " + SENTINEL + "\r\nAuthorization: Bearer "
        + MARKER + "\r\nContent-Length: 0\r\n\r\n");

    assertThat(chain.awaitLines(1))
        .isNotEmpty()
        .noneMatch(line -> line.contains(MARKER));
    assertThat(hook.requests())
        .singleElement()
        .satisfies(request -> {
          assertThat(request.query())
              .contains("key=" + MARKER);
          assertThat(request.headers()
              .firstValue("authorization"))
              .contains("Bearer " + MARKER);
        });
  }

  private Function<BrokeredRequest, CompletableFuture<BrokeredResponse>> failing(String failure) {
    return request -> switch (failure) {
      case "handle" -> throw new IllegalStateException(MARKER);
      case "null" -> null;
      case "stage" -> CompletableFuture.failedFuture(new IllegalStateException(MARKER));
      case "error" -> throw new InternalError(MARKER);
      case "http" -> throw new HttpException.RuntimeException(500, MARKER);
      case "field" -> CompletableFuture.completedFuture(ScriptedHook.response(200, Map.of("X-Bad", List.of(MARKER + "\r\nX: y")), ""));
      default -> {
        request.body()
            .subscribe(new Flow.Subscriber<>() {
              @Override
              public void onSubscribe(Flow.Subscription subscription) {
                subscription.request(1);
              }

              @Override
              public void onNext(ByteBuffer buffer) {
                throw new IllegalStateException(MARKER);
              }

              @Override
              public void onError(Throwable failure) {
                return;
              }

              @Override
              public void onComplete() {
                return;
              }
            });
        yield new CompletableFuture<>();
      }
    };
  }

  private BrokeredChain askingChain(List<BrokeredUpstream> upstreams) throws Exception {
    return chain(BrokeredChainSettings.of(upstreams)
        .withAsk(request -> {
          asked.incrementAndGet();
          return CompletableFuture.completedFuture(Decision.ALLOW);
        }, ReportedResolver.of((host, port, context, promise) -> {
          lookedUp.add(host);
          promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), 9)));
        })));
  }

  private BrokeredChain chain(BrokeredChainSettings settings) throws Exception {
    BrokeredChain chain = BrokeredChain.start(settings);
    opened.add(chain);
    return chain;
  }

  private static BrokeredUpstream upstream(ScriptedHook hook) {
    return BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES);
  }

  private static String post(String target) {
    return "POST " + target + " HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: 0\r\n\r\n";
  }

  private static String get(String target, String host) {
    return "GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
  }

  private static boolean brokered(Thread thread) {
    return thread.isVirtual() && thread.getName()
        .startsWith("warden-brokered-");
  }

  private static String mixedCase(String field) {
    StringBuilder mixed = new StringBuilder();
    for (int index = 0; index < field.length(); index++) {
      char character = field.charAt(index);
      mixed.append(index % 2 == 0 ? Character.toUpperCase(character) : Character.toLowerCase(character));
    }
    return mixed.toString();
  }

  private static byte[][] slices(byte[] bytes, int size) {
    List<byte[]> slices = new ArrayList<>();
    for (int start = 0; start < bytes.length; start += size) {
      slices.add(Arrays.copyOfRange(bytes, start, Math.min(bytes.length, start + size)));
    }
    return slices.toArray(byte[][]::new);
  }

  private static byte[] chunkedBody(byte[] body) {
    ByteArrayOutputStream chunked = new ByteArrayOutputStream();
    for (int start = 0; start < body.length; start += 8192) {
      int length = Math.min(8192, body.length - start);
      String size = Integer.toHexString(length) + "\r\n";
      chunked.writeBytes(size.getBytes(StandardCharsets.US_ASCII));
      chunked.write(body, start, length);
      chunked.writeBytes("\r\n".getBytes(StandardCharsets.US_ASCII));
    }
    chunked.writeBytes("0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
    return chunked.toByteArray();
  }

  private static String sha256(byte[] bytes) throws Exception {
    return HexFormat.of()
        .formatHex(MessageDigest.getInstance("SHA-256")
            .digest(bytes));
  }

  private static byte[] digest(byte[] bytes) {
    try {
      String hex = sha256(bytes);
      return hex.getBytes(StandardCharsets.US_ASCII);
    } catch (Exception unavailable) {
      throw new IllegalStateException(unavailable);
    }
  }

  private static String exchangeOverSocket(int port, String raw) throws Exception {
    try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
      socket.setSoTimeout((int) TimeUnit.SECONDS.toMillis(WAIT_SECONDS));
      BrokeredChain.write(socket, raw);
      InputStream input = socket.getInputStream();
      byte[] buffer = new byte[4096];
      int read = input.read(buffer);
      return read < 0 ? "" : new String(buffer, 0, read, StandardCharsets.ISO_8859_1);
    }
  }

  private static List<String> awaitLines(List<String> lines, int count) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (lines.size() < count && System.nanoTime() - deadline < 0) {
      Thread.sleep(2);
    }
    return List.copyOf(lines);
  }
}
