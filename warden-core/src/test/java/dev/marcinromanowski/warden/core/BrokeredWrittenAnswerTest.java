package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.BrokeredWriter;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredWrittenAnswerTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String PATH = "/v1/responses";
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + PATH;
  private static final String MARKER = "marker-3f77";
  private static final long WAIT_SECONDS = 10;

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();
  private final CountDownLatch release = new CountDownLatch(1);

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    release.countDown();
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @Test
  void eachWriteReachesTheClientBeforeTheNextAndTheReturnIsTheNormalEnd() throws Exception {
    CountDownLatch firstRead = new CountDownLatch(1);
    BrokeredChain chain = chain(200, body -> {
      body.write(bytes("first;"));
      firstRead.await();
      body.write(bytes("second;"));
    });

    String first;
    String second;
    try (StreamClient client = StreamClient.sending(chain, request("POST"))) {
      first = client.readUntil("first;");
      firstRead.countDown();
      second = client.readUntil(StreamClient.LAST_CHUNK);
    }

    assertThat(first)
        .startsWith("HTTP/1.1 200 ")
        .endsWith("first;");
    assertThat(second)
        .contains("second;")
        .endsWith(StreamClient.LAST_CHUNK);
    assertThat(awaitReleased(chain))
        .isZero();
  }

  @Test
  void throwAfteraWriteEndsTheConnectionWithoutTheLastChunkAndWithoutItsText() throws Exception {
    BrokeredChain chain = chain(200, body -> {
      body.write(bytes("first"));
      throw new IllegalStateException(MARKER);
    });

    String received;
    try (StreamClient client = StreamClient.sending(chain, request("POST"))) {
      received = client.rest();
    }

    assertThat(received)
        .startsWith("HTTP/1.1 200 ")
        .doesNotEndWith(StreamClient.LAST_CHUNK)
        .doesNotEndWith(StreamClient.UNENDED)
        .doesNotContain(MARKER);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " failed-after-head 200 the brokered answer stopped");
  }

  @ParameterizedTest
  @CsvSource({"HEAD, 200", "POST, 204", "POST, 304"})
  void writerOfAnAnswerWithoutaBodyNeverRuns(String method, int status) throws Exception {
    AtomicInteger runs = new AtomicInteger();
    BrokeredChain chain = chain(status, body -> runs.incrementAndGet());

    String head;
    try (StreamClient client = StreamClient.sending(chain, request(method))) {
      head = client.readUntil("\r\n\r\n");
    }

    assertThat(head)
        .startsWith("HTTP/1.1 " + status + " ");
    assertThat(awaitReleased(chain))
        .isZero();
    assertThat(runs)
        .hasValue(0);
  }

  @Test
  void writerOfAnAnswerThatComesTooLateNeverRuns() throws Exception {
    AtomicInteger runs = new AtomicInteger();
    RecordingFuture late = new RecordingFuture(false);
    BrokeredChain chain = chain(BrokeredUpstream.sentinel(SENTINEL, request -> late, BrokeredRoute.exact("POST", PATH))
        .withAnswerTimeout(Duration.ofSeconds(1)));

    String answered;
    try (StreamClient client = StreamClient.sending(chain, request("POST"))) {
      answered = client.readUntil("\r\n\r\n");
    }
    late.complete(answer(200, body -> runs.incrementAndGet()));
    Thread.sleep(200);

    assertThat(answered)
        .startsWith("HTTP/1.1 504 ");
    assertThat(awaitReleased(chain))
        .isZero();
    assertThat(runs)
        .hasValue(0);
  }

  @Test
  void writerThatSwallowsTheInterruptOfTheCloseKeepsItsLiveCallUntilItReturnsAndTheCloseDoesNotWait() throws Exception {
    CountDownLatch started = new CountDownLatch(1);
    CountDownLatch interrupted = new CountDownLatch(1);
    BrokeredChain chain = chain(200, body -> {
      started.countDown();
      while (release.getCount() > 0) {
        try {
          release.await();
        } catch (InterruptedException swallowed) {
          interrupted.countDown();
        }
      }
    });
    StreamClient client = StreamClient.sending(chain, request("POST"));
    opened.add(client);
    assertThat(started.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();

    CompletableFuture<Void> closing = CompletableFuture.runAsync(() -> closeUnchecked(chain));

    assertThat(closing)
        .succeedsWithin(Duration.ofSeconds(5));
    assertThat(interrupted.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    assertThat(chain.liveCalls(SENTINEL))
        .isOne();
    release.countDown();
    assertThat(awaitReleased(chain))
        .isZero();
  }

  private BrokeredChain chain(int status, BrokeredWriter writer) throws Exception {
    return chain(BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(answer(status, writer)),
        BrokeredRoute.exact("POST", PATH), BrokeredRoute.exact("HEAD", PATH)));
  }

  private BrokeredChain chain(BrokeredUpstream upstream) throws Exception {
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(upstream))
        .withSockets());
    opened.add(chain);
    return chain;
  }

  private static BrokeredResponse answer(int status, BrokeredWriter writer) {
    return BrokeredResponse.writing(status, HttpHeaders.of(Map.of(), (name, value) -> true), writer);
  }

  private static void closeUnchecked(BrokeredChain chain) {
    try {
      chain.close();
    } catch (Exception unclosed) {
      throw new IllegalStateException(unclosed);
    }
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

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.US_ASCII);
  }

  private static String request(String method) {
    return method + " http://" + SENTINEL + PATH + " HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: 0\r\n\r\n";
  }
}
