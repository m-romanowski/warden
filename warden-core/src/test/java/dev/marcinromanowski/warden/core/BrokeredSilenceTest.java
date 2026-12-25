package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredSilenceTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + "/v1/responses";
  private static final String POST = "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
      + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  private static final Duration SILENCE = Duration.ofSeconds(1);
  private static final String LINE = ": waiting\n";
  private static final String UNREAD_LINE = ": " + "w".repeat(32 * 1024 * 1024) + "\n";
  private static final long WAIT_SECONDS = 10;
  private static final long TWO_SILENCES_MILLIS = 2_300;

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();
  private final PushedBody body = new PushedBody();

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @Test
  void writesTheLineBeforeTheFirstBatchAndBetweenTwoLinesOfTheBody() throws Exception {
    BrokeredChain chain = chain(LINE);

    String beforeTheFirst;
    String between;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      beforeTheFirst = client.readUntil(LINE);
      body.awaitDemand();
      body.push(bytes("data: 1\n"));
      between = client.readUntil(LINE);
    }

    assertThat(beforeTheFirst)
        .endsWith(LINE);
    assertThat(between)
        .contains("data: 1\n")
        .endsWith(LINE);
  }

  @ParameterizedTest
  @CsvSource({"in a line, false", "with a carriage return, false", "with a line feed, true"})
  void writesTheLineOnlyBehindaBatchThatEndsWithaLineFeed(String ending, boolean lined) throws Exception {
    BrokeredChain chain = chain(LINE);
    String pushed = "data: 1" + switch (ending) {
      case "with a carriage return" -> "\r";
      case "with a line feed" -> "\n";
      default -> "";
    };

    String received;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      body.awaitDemand();
      body.push(bytes(pushed));
      body.awaitDemand();
      Thread.sleep(TWO_SILENCES_MILLIS);
      body.push(bytes("last\n"));
      body.complete();
      received = client.readUntil(StreamClient.LAST_CHUNK);
    }
    String behindTheBatch = received.substring(received.indexOf(pushed), received.indexOf("last\n"));

    assertThat(behindTheBatch.contains(LINE))
        .isEqualTo(lined);
  }

  @Test
  void batchWithoutBytesLeavesTheBodyBetweenTwoLines() throws Exception {
    BrokeredChain chain = chain(LINE);

    String received;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      body.awaitDemand();
      body.push(bytes("data: 1\n"));
      body.awaitDemand();
      body.push(new byte[0]);
      client.readUntil("data: 1\n");
      received = client.readUntil(LINE);
    }

    assertThat(received)
        .endsWith(LINE);
  }

  @Test
  void batchAndEndThatComeWhileTheLineIsWrittenFollowItWhole() throws Exception {
    BrokeredChain chain = chain(UNREAD_LINE);

    String received;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      client.readUntil(": w");
      body.awaitDemand();
      body.push(bytes("data: 1\n"));
      body.complete();
      Thread.sleep(200);
      received = client.rest();
    }
    int batch = received.indexOf("data: 1\n");

    assertThat(batch)
        .isPositive();
    assertThat(received.substring(0, batch)
        .chars()
        .filter(character -> character == 'w')
        .count())
        .isEqualTo(UNREAD_LINE.length() - ": w\n".length());
    assertThat(received.substring(batch))
        .startsWith("data: 1\n")
        .endsWith(StreamClient.LAST_CHUNK)
        .doesNotContain(": w");
    assertThat(chain.exchangeLines())
        .containsExactly(SUBJECT + " brokered");
  }

  @Test
  void endThatComesWhileTheLineIsWrittenFollowsItAndNoLineFollowsTheEnd() throws Exception {
    BrokeredChain chain = chain(UNREAD_LINE);

    String received;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      client.readUntil(": w");
      body.awaitDemand();
      body.complete();
      Thread.sleep(200);
      received = client.rest();
    }

    assertThat(received)
        .endsWith("w\n\r\n" + StreamClient.LAST_CHUNK);
    assertThat(received.indexOf(": "))
        .isNegative();
  }

  @Test
  void silenceThatPassedAsaBatchCameGivesNoLineBeforeTheNextOne() throws Exception {
    CountDownLatch passed = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    opened.add(release::countDown);
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body)
            .withLineInSilence(SILENCE, LINE)), RESPONSES);
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(upstream))
        .withSockets()
        .withDecisionPause(state -> {
          if (state == BrokeredState.SILENCE_PASSED && passed.getCount() > 0) {
            passed.countDown();
            awaitThroughInterrupts(release);
          }
        }));
    opened.add(chain);

    long untilTheLine;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      body.awaitDemand();
      assertThat(passed.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      body.push(bytes("data: 1\n"));
      client.readUntil("data: 1\n");
      body.awaitDemand();
      long batchRead = System.nanoTime();
      release.countDown();
      client.readUntil(LINE);
      untilTheLine = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - batchRead);
    }

    assertThat(untilTheLine)
        .isGreaterThan(SILENCE.toMillis() / 2);
  }

  @Test
  void linesDoNotKeepaStuckHookPastTheGapTimeout() throws Exception {
    BrokeredChain chain = chain(LINE, Duration.ofSeconds(3), SandboxProxyServer.IDLE_TIMEOUT_MILLIS);

    long started = System.nanoTime();
    String received;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      received = client.rest();
    }
    long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

    assertThat(received)
        .contains(LINE)
        .doesNotEndWith(StreamClient.LAST_CHUNK);
    assertThat(elapsed)
        .isGreaterThan(2_900L);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " failed-after-head 200 the brokered answer went silent past its gap timeout");
  }

  @Test
  void batchHeldBehindAnUnreadLineKeepsTheGapTimeoutOutOfIt() throws Exception {
    BrokeredChain chain = chain(UNREAD_LINE, Duration.ofSeconds(2), SandboxProxyServer.IDLE_TIMEOUT_MILLIS);

    String received;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      client.readUntil(": w");
      body.awaitDemand();
      body.push(bytes("data: 1\n"));
      Thread.sleep(2_500);
      Thread.startVirtualThread(this::completeOnceAsked);
      received = client.rest();
    }

    assertThat(received.substring(Math.max(0, received.length() - 64)))
        .contains("data: 1\n")
        .endsWith(StreamClient.LAST_CHUNK);
    assertThat(chain.exchangeLines())
        .containsExactly(SUBJECT + " brokered");
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void failureOfTheHookWhileTheLineIsWrittenCutsTheAnswer(boolean behindaHeldBatch) throws Exception {
    BrokeredChain chain = chain(UNREAD_LINE);

    String received;
    try (StreamClient client = StreamClient.sending(chain, POST)) {
      client.readUntil(": w");
      body.awaitDemand();
      if (behindaHeldBatch) {
        body.push(bytes("data: 1\n"));
      }
      body.fail(new IllegalStateException("the hook failed"));
      awaitThat(() -> chain.liveCalls(SENTINEL) == 0);
      received = client.rest();
    }

    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
    assertThat(received.length())
        .isLessThan(UNREAD_LINE.length());
    assertThat(received.substring(Math.max(0, received.length() - 64)))
        .doesNotEndWith(StreamClient.LAST_CHUNK)
        .doesNotEndWith(StreamClient.UNENDED)
        .doesNotContain("data: 1");
  }

  @Test
  void clientThatLeavesInaSilenceEndsTheWriter() throws Exception {
    CountDownLatch interrupted = new CountDownLatch(1);
    BrokeredChain chain = chain(BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.writing(200, HttpHeaders.of(Map.of(), (name, value) -> true), written -> {
          CompletableFuture<?> never = new CompletableFuture<>();
          try {
            never.get();
          } catch (InterruptedException left) {
            interrupted.countDown();
          }
        })
            .withLineInSilence(SILENCE, LINE)), RESPONSES), SandboxProxyServer.IDLE_TIMEOUT_MILLIS);

    try (StreamClient client = StreamClient.sending(chain, POST)) {
      client.readUntil(LINE);
    }

    assertThat(interrupted.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    awaitThat(() -> chain.liveCalls(SENTINEL) == 0);
    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void closeReturnsWhileaLineIsWrittenAndTheLiveCallComesBackOnceTheWriterReturned(boolean slowly) throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    opened.add(release::countDown);
    BrokeredChain chain = chain(BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.writing(200, HttpHeaders.of(Map.of(), (name, value) -> true), written -> returnOn(release, slowly))
            .withLineInSilence(SILENCE, UNREAD_LINE)), RESPONSES), SandboxProxyServer.IDLE_TIMEOUT_MILLIS);
    StreamClient client = StreamClient.sending(chain, POST);
    opened.add(client);
    client.readUntil(": w");

    CompletableFuture<Void> closing = CompletableFuture.runAsync(() -> closeUnchecked(chain));

    assertThat(closing)
        .succeedsWithin(Duration.ofSeconds(5));
    if (slowly) {
      assertThat(chain.liveCalls(SENTINEL))
          .isOne();
    }
    release.countDown();
    awaitThat(() -> chain.liveCalls(SENTINEL) == 0);
    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
  }

  private static void returnOn(CountDownLatch release, boolean swallowingInterrupts) throws InterruptedException {
    while (release.getCount() > 0) {
      try {
        release.await();
      } catch (InterruptedException interrupted) {
        if (!swallowingInterrupts) {
          throw interrupted;
        }
      }
    }
  }

  private void completeOnceAsked() {
    try {
      body.awaitDemand();
    } catch (InterruptedException interrupted) {
      return;
    }
    body.complete();
  }

  private static void awaitThroughInterrupts(CountDownLatch latch) {
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException swallowed) {
        continue;
      }
    }
  }

  private BrokeredChain chain(String line) throws Exception {
    return chain(line, BrokeredUpstream.DEFAULT_BODY_GAP_TIMEOUT, SandboxProxyServer.IDLE_TIMEOUT_MILLIS);
  }

  private BrokeredChain chain(String line, Duration gap, long idleMillis) throws Exception {
    return chain(BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body)
            .withLineInSilence(SILENCE, line)), RESPONSES)
        .withBodyGapTimeout(gap), idleMillis);
  }

  private BrokeredChain chain(BrokeredUpstream upstream, long idleMillis) throws Exception {
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(upstream))
        .withIdleMillis(idleMillis)
        .withSockets());
    opened.add(chain);
    return chain;
  }

  private static void closeUnchecked(BrokeredChain chain) {
    try {
      chain.close();
    } catch (Exception unclosed) {
      throw new IllegalStateException(unclosed);
    }
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (!reached.getAsBoolean() && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.US_ASCII);
  }
}
