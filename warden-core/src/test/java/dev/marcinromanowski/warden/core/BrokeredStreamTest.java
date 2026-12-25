package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.http.HttpTester;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredStreamTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + "/v1/responses";
  private static final String MARKER = "marker-7d40";
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");
  private static final String LAST_CHUNK = "0\r\n\r\n";
  private static final String UNENDED = "[the connection stayed open]";
  private static final long WAIT_SECONDS = 10;
  private static final int UNREAD_BYTES = 32 * 1024 * 1024;
  private static final int BATCHES = 5;
  private static final Duration GAP = Duration.ofSeconds(1);
  private static final long PAUSE_MILLIS = 400;

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @Test
  void endsTheConnectionWithoutTheLastChunkWhenTheBodyFailsBehindItsFirstBatch() throws Exception {
    PushedBody body = new PushedBody();
    BrokeredChain chain = chain(answering(body));

    String received;
    String rest;
    try (Socket client = chain.socket()) {
      BrokeredChain.write(client, post());
      assertThat(body.awaitDemand())
          .isTrue();
      body.push(bytes("first"));
      received = readUntil(client.getInputStream(), "first");
      body.fail(new IllegalStateException(MARKER));
      rest = restOf(client.getInputStream());
    }

    assertThat(received)
        .startsWith("HTTP/1.1 200 ")
        .endsWith("first");
    assertThat(received + rest)
        .doesNotEndWith(LAST_CHUNK)
        .doesNotEndWith(UNENDED)
        .doesNotContain(MARKER);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " failed-after-head 200 the brokered answer stopped");
    assertThat(awaitReleased(chain))
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(strings = {"failure", "second batch without demand"})
  void endsTheConnectionWithoutTheLastChunkWhenTheBodyFailsWhileItsFirstBatchIsStillWritten(String ending) throws Exception {
    PushedBody body = new PushedBody();
    BrokeredChain chain = chain(answering(body));

    String received;
    String rest;
    try (Socket client = chain.socket()) {
      BrokeredChain.write(client, post());
      assertThat(body.awaitDemand())
          .isTrue();
      body.push(new byte[UNREAD_BYTES]);
      received = readUntil(client.getInputStream(), "\r\n\r\n");
      if (ending.equals("failure")) {
        body.fail(new IllegalStateException(MARKER));
      } else {
        body.push(bytes("second"));
      }
      assertThat(body.cancellation()
          .await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      rest = restOf(client.getInputStream());
    }

    assertThat(received)
        .startsWith("HTTP/1.1 200 ");
    assertThat(rest.length())
        .isLessThan(UNREAD_BYTES);
    assertThat(rest.substring(Math.max(0, rest.length() - 64)))
        .doesNotEndWith(LAST_CHUNK)
        .doesNotEndWith(UNENDED)
        .doesNotContain("second");
    assertThat(chain.awaitExchangeLines(2))
        .hasSize(2)
        .last()
        .asString()
        .startsWith(SUBJECT + " failed-after-head 200 ");
    assertThat(awaitReleased(chain))
        .isZero();
  }

  @Test
  void passesEachBatchOfaSlowAnswerOnAtOnceOverLongerThanTheGapTimeout() throws Exception {
    ChunkedUpstream origin = ChunkedUpstream.start();
    opened.add(origin);
    HttpClient client = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .build();
    opened.add(client);
    HttpRequest sent = HttpRequest.newBuilder(URI.create("http://" + InetAddress.getLoopbackAddress()
        .getHostAddress() + ":" + origin.port() + "/"))
        .build();
    BrokeredChain chain = chain(BrokeredUpstream.sentinel(SENTINEL, request -> BrokeredResponse.answeringAfter(
        CompletableFuture.completedFuture("ready"), ready -> client.sendAsync(sent, HttpResponse.BodyHandlers.ofPublisher())), RESPONSES)
        .withBodyGapTimeout(GAP));

    List<String> arrived = new ArrayList<>();
    String head;
    String rest;
    long streamed;
    try (Socket payload = chain.socket()) {
      BrokeredChain.write(payload, post());
      origin.acceptAndSendTheHead();
      InputStream input = payload.getInputStream();
      head = readUntil(input, "\r\n\r\n");
      long started = System.nanoTime();
      for (int index = 0; index < BATCHES; index++) {
        Thread.sleep(PAUSE_MILLIS);
        String batch = "batch-" + index + ";";
        origin.send(batch);
        arrived.add(readUntil(input, ";"));
      }
      streamed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
      origin.end();
      rest = readUntil(input, LAST_CHUNK);
    }

    assertThat(head)
        .startsWith("HTTP/1.1 200 ");
    assertThat(arrived)
        .hasSize(BATCHES)
        .allMatch(batch -> batch.endsWith(";"));
    assertThat(streamed)
        .isGreaterThan(GAP.toMillis());
    assertThat(rest)
        .endsWith(LAST_CHUNK);
    assertThat(chain.exchangeLines())
        .containsExactly(SUBJECT + " brokered");
  }

  @Test
  void answersInTheHooksOwnWords() throws Exception {
    BrokeredChain chain = chain(BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(403, HttpHeaders.of(Map.of("Content-Type", List.of("text/plain")), (name, value) -> true),
            bytes("wrong key"))), RESPONSES));

    HttpTester.Response response;
    try (Socket client = chain.socket()) {
      BrokeredChain.write(client, post());
      response = HttpTester.parseResponse(HttpTester.from(client.getInputStream()));
    }

    assertThat(List.of(response.getStatus(), response.get("Content-Type"), response.getContent()))
        .containsExactly(403, "text/plain", "wrong key");
  }

  @Test
  void givesTheLiveCallBackWhenItsClientLeftBeforeTheHead() throws Exception {
    RecordingFuture open = new RecordingFuture(true);
    ScriptedHook hook = new ScriptedHook(request -> open);
    BrokeredChain chain = chain(BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES)
        .withAnswerTimeout(Duration.ofSeconds(1)));

    try (Socket client = chain.socket()) {
      BrokeredChain.write(client, post());
      awaitThat(() -> hook.calls() == 1);
    }

    assertThat(open.cancelCalled()
        .await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    assertThat(awaitReleased(chain))
        .isZero();
  }

  @Test
  void cancelsTheBodyAndGivesTheLiveCallBackWhenItsClientLeftBetweenTwoBatches() throws Exception {
    PushedBody body = new PushedBody();
    BrokeredChain chain = chain(answering(body));

    try (Socket client = chain.socket()) {
      BrokeredChain.write(client, post());
      assertThat(body.awaitDemand())
          .isTrue();
      body.push(bytes("first"));
      readUntil(client.getInputStream(), "first");
    }
    for (int pushed = 0; pushed < BATCHES * BATCHES && !body.cancellation()
        .await(100, TimeUnit.MILLISECONDS); pushed++) {
      body.awaitDemand();
      body.push(bytes("later"));
    }

    assertThat(body.cancellation()
        .getCount())
        .isZero();
    assertThat(awaitReleased(chain))
        .isZero();
    assertThat(chain.awaitExchangeLines(2))
        .hasSize(2)
        .last()
        .asString()
        .startsWith(SUBJECT + " failed-after-head 200 ");
  }

  private static BrokeredUpstream answering(PushedBody body) {
    return BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body)), RESPONSES);
  }

  private BrokeredChain chain(BrokeredUpstream upstream) throws Exception {
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(upstream))
        .withSockets());
    opened.add(chain);
    return chain;
  }

  private static int awaitReleased(BrokeredChain chain) throws InterruptedException {
    awaitThat(() -> chain.liveCalls(SENTINEL) == 0);
    return chain.liveCalls(SENTINEL);
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (!reached.getAsBoolean() && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }
  }

  private static String readUntil(InputStream input, String end) throws IOException {
    StringBuilder read = new StringBuilder();
    while (!read.toString()
        .endsWith(end)) {
      int next = input.read();
      if (next < 0) {
        break;
      }
      read.append((char) next);
    }
    return read.toString();
  }

  private static String restOf(InputStream input) {
    ByteArrayOutputStream rest = new ByteArrayOutputStream();
    byte[] buffer = new byte[64 * 1024];
    String ended = "";
    try {
      int read = input.read(buffer);
      while (read >= 0) {
        rest.write(buffer, 0, read);
        read = input.read(buffer);
      }
    } catch (SocketTimeoutException open) {
      ended = UNENDED;
    } catch (IOException reset) {
      ended = "";
    }
    return rest.toString(StandardCharsets.ISO_8859_1) + ended;
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.US_ASCII);
  }

  private static String post() {
    return "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: 0\r\n\r\n";
  }
}
