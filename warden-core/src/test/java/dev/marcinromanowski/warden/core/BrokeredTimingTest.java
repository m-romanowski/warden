package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredTimingTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + "/v1/responses";
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");
  private static final long ONE_SECOND = 1_000;
  private static final long TWO_SECONDS = 2_000;
  private static final int MIB = 1024 * 1024;
  private static final long WAIT_SECONDS = 10;
  private static final String UNANSWERED = "no answer within the socket timeout";

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @Test
  void answers504WithinTheAnswerTimeoutCancelsTheFutureAndInterruptsaBlockedHook() throws Exception {
    RecordingFuture future = new RecordingFuture(true);
    CountDownLatch interrupted = new CountDownLatch(1);
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> {
      try {
        Thread.sleep(Duration.ofMinutes(1));
      } catch (InterruptedException woken) {
        interrupted.countDown();
      }
      return future;
    }, RESPONSES)
        .withAnswerTimeout(Duration.ofSeconds(1));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream)));

    long started = System.nanoTime();
    HttpTester.Response response = chain.send(post());
    long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

    assertThat(response.getStatus())
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    assertThat(elapsed)
        .isBetween(ONE_SECOND, TWO_SECONDS);
    assertThat(interrupted.await(1, TimeUnit.SECONDS))
        .isTrue();
    assertThat(future.cancelCalled()
        .await(1, TimeUnit.SECONDS))
        .isTrue();
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " refused=504 no brokered answer within its answer timeout");
  }

  @Test
  void cutsaHookSilentAfterItsHeadWithinTheGapTimeout() throws Exception {
    BatchPublisher body = BatchPublisher.silentAfter("first".getBytes(StandardCharsets.UTF_8));
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> answered(body), RESPONSES)
        .withBodyGapTimeout(Duration.ofSeconds(1));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withSockets());

    try (Socket socket = chain.socket()) {
      BrokeredChain.write(socket, post());
      InputStream input = socket.getInputStream();
      String head = readUntil(input, "first");
      long started = System.nanoTime();
      String rest = restOf(input);
      long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

      assertThat(head)
          .startsWith("HTTP/1.1 200 ");
      assertThat(rest)
          .doesNotEndWith("0\r\n\r\n")
          .doesNotEndWith(UNANSWERED);
      assertThat(elapsed)
          .isBetween(ONE_SECOND - 100, TWO_SECONDS);
    }
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " failed-after-head 200 the brokered answer went silent past its gap timeout");
    assertThat(body.cancellation()
        .await(1, TimeUnit.SECONDS))
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"next wait", "draining body"})
  void gapThatPassedAsItsBatchCameCutsNeitherTheNextWaitNorTheDrainingBody(String behind) throws Exception {
    PushedBody body = new PushedBody();
    CountDownLatch passed = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    opened.add(release::countDown);
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body)), RESPONSES)
        .withBodyGapTimeout(Duration.ofSeconds(1));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withSockets()
        .withDecisionPause(state -> {
          if (state == BrokeredState.GAP_PASSED && passed.getCount() > 0) {
            passed.countDown();
            awaitQuietly(release);
          }
        }));
    boolean draining = behind.equals("draining body");

    String received;
    try (Socket socket = chain.socket()) {
      BrokeredChain.write(socket, "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
          + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      body.awaitDemand();
      assertThat(passed.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      body.push(draining ? new byte[32 * MIB] : "first".getBytes(StandardCharsets.UTF_8));
      if (draining) {
        readUntil(socket.getInputStream(), "\r\n\r\n");
        body.complete();
      } else {
        readUntil(socket.getInputStream(), "first");
        body.awaitDemand();
      }
      release.countDown();
      Thread.sleep(300);
      if (!draining) {
        body.push("second".getBytes(StandardCharsets.UTF_8));
        body.complete();
      }
      received = restOf(socket.getInputStream());
    }

    assertThat(received.substring(Math.max(0, received.length() - 64)))
        .endsWith("0\r\n\r\n");
    assertThat(chain.exchangeLines())
        .containsExactly(SUBJECT + " brokered");
  }

  @Test
  void delivers200ToaWaitingClientPastTheConnectorIdleTimeout() throws Exception {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.supplyAsync(
        () -> ScriptedHook.response(200, Map.of(), "late"), CompletableFuture.delayedExecutor(2, TimeUnit.SECONDS)), RESPONSES)
        .withAnswerTimeout(Duration.ofSeconds(3));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withIdleMillis(ONE_SECOND)
        .withSockets());

    try (Socket socket = chain.socket()) {
      BrokeredChain.write(socket, post());
      HttpTester.Response response = responseOf(socket);

      assertThat(List.of(response.getStatus(), response.getContent()))
          .containsExactly(HttpStatus.OK_200, "late");
    }
  }

  @Test
  void cutsaClientThatStopsReadingAtTheConnectorIdleTimeoutWithTheLineOfTheEndedConnection() throws Exception {
    byte[][] batches = new byte[32][];
    for (int index = 0; index < batches.length; index++) {
      batches[index] = new byte[MIB];
    }
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> answered(BatchPublisher.of(batches)), RESPONSES)
        .withBodyGapTimeout(Duration.ofSeconds(10));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withIdleMillis(ONE_SECOND)
        .withSockets());

    try (Socket socket = chain.socket()) {
      socket.setReceiveBufferSize(4096);
      long started = System.nanoTime();
      BrokeredChain.write(socket, post());
      List<String> lines = chain.awaitExchangeLines(2);
      long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

      assertThat(lines)
          .hasSize(2)
          .last()
          .satisfies(line -> assertThat(line)
              .isIn(
                  SUBJECT + " failed-after-head 200 " + RefusalReason.PROXY_ENDED,
                  SUBJECT + " failed-after-head 200 " + RefusalReason.CLIENTS_CONNECTION
              ));
      assertThat(elapsed)
          .isBetween(ONE_SECOND, TWO_SECONDS);
    }
  }

  @Test
  void answers408ToaSilentUploadAndFailsTheHooksSubscriber() throws Exception {
    BodyCollector collector = new BodyCollector();
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> {
      request.body()
          .subscribe(collector);
      return collector.body()
          .thenApply(bytes -> ScriptedHook.response(200, Map.of(), "read"));
    }, RESPONSES)
        .withAnswerTimeout(Duration.ofSeconds(10));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withIdleMillis(ONE_SECOND)
        .withSockets());

    try (Socket socket = chain.socket()) {
      long started = System.nanoTime();
      BrokeredChain.write(socket, "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
          + "\r\nContent-Length: 10\r\n\r\nhello");
      HttpTester.Response response = responseOf(socket);
      long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

      assertThat(response.getStatus())
          .isEqualTo(HttpStatus.REQUEST_TIMEOUT_408);
      assertThat(elapsed)
          .isBetween(ONE_SECOND, TWO_SECONDS);
    }
    assertThat(collector.body())
        .failsWithin(Duration.ofSeconds(5));
    assertThat(collector.received())
        .isEqualTo(5);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " refused=408 the client's upload went silent");
  }

  @Test
  void endsaSilentHookWithinTheAnswerTimeoutOnceItsClientLeft() throws Exception {
    RecordingFuture future = new RecordingFuture(true);
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> future, RESPONSES)
        .withAnswerTimeout(Duration.ofSeconds(2));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withSockets());

    long started;
    try (Socket socket = chain.socket()) {
      BrokeredChain.write(socket, post());
      Thread.sleep(200);
      started = System.nanoTime();
    }

    assertThat(future.cancelCalled()
        .await(3, TimeUnit.SECONDS))
        .isTrue();
    assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
        .isLessThan(TWO_SECONDS + 500);
  }

  private BrokeredChain chain(BrokeredChainSettings settings) throws Exception {
    BrokeredChain chain = BrokeredChain.start(settings);
    opened.add(chain);
    return chain;
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(WAIT_SECONDS, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static CompletableFuture<BrokeredResponse> answered(BatchPublisher body) {
    return CompletableFuture.completedFuture(BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body));
  }

  private static String post() {
    return "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: 0\r\n\r\n";
  }

  private static String restOf(InputStream input) {
    try {
      return new String(input.readAllBytes(), StandardCharsets.ISO_8859_1);
    } catch (IOException unanswered) {
      return UNANSWERED;
    }
  }

  private static HttpTester.Response responseOf(Socket socket) {
    HttpTester.Response response;
    try {
      response = HttpTester.parseResponse(HttpTester.from(socket.getInputStream()));
    } catch (IOException unanswered) {
      response = null;
    }
    if (response == null) {
      response = HttpTester.parseResponse("HTTP/1.1 599 Unanswered\r\nContent-Length: 0\r\n\r\n");
    }
    return response;
  }

  private static String readUntil(InputStream input, String marker) throws Exception {
    StringBuilder read = new StringBuilder();
    while (read.indexOf(marker) < 0) {
      int next = input.read();
      if (next < 0) {
        break;
      }
      read.append((char) next);
    }
    return read.toString();
  }
}
