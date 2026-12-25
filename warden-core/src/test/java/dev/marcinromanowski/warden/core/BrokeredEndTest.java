package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredRequest;
import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredEndTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String FIRST = "HTTP POST http://" + SENTINEL + "/v1/first";
  private static final String SECOND = "HTTP POST http://" + SENTINEL + "/v1/second";
  private static final BrokeredRoute EVERY = BrokeredRoute.prefix("POST", "/v1/");
  private static final long WAIT_SECONDS = 10;
  private static final long IDLE_MILLIS = 1_000;
  private static final long SHORT_STOP_MILLIS = 500;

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
  void neverCallsTheHookOfAnExchangeThatOpensOnceTheProxyClosed() throws Exception {
    ScriptedHook hook = new ScriptedHook(request -> new CompletableFuture<>());
    CountDownLatch betweenItsLineAndItsOpening = new CountDownLatch(1);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, EVERY)))
        .withServer(stoppingSoon())
        .withSockets()
        .withConsumer(line -> {
          if (line.endsWith(" brokered")) {
            betweenItsLineAndItsOpening.countDown();
            awaitThroughInterrupts(release);
          }
        }));
    Socket client = chain.socket();
    opened.add(client);
    BrokeredChain.write(client, post("first", 0));
    assertThat(betweenItsLineAndItsOpening.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();

    chain.close();
    release.countDown();
    awaitThat(() -> chain.callbacks()
        .completions()
        .containsValue(1));
    awaitThat(() -> chain.liveCalls(SENTINEL) == 0 && chain.aliveThreads()
        .isEmpty());

    assertThat(chain.callbacks()
        .completions())
        .isEqualTo(Map.of("/v1/first", 1));
    assertThat(hook.calls())
        .isZero();
    assertThat(chain.aliveThreads())
        .isEmpty();
    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
  }

  @ParameterizedTest
  @CsvSource({"413, 413", "408, 408", "gone, 0", "subscriber, 502"})
  void interruptsaHookThatBlocksInHandleWhenItsUploadEndsTheExchange(String ending, int status) throws Exception {
    CountDownLatch interrupted = new CountDownLatch(1);
    BrokeredChain chain = blockedChain(ending, interrupted, new CompletableFuture<>());

    int answered = upload(chain, ending);
    boolean interruptedInTime = interrupted.await(WAIT_SECONDS, TimeUnit.SECONDS);
    awaitThat(() -> chain.liveCalls(SENTINEL) == 0);

    assertThat(answered)
        .isEqualTo(status);
    assertThat(interruptedInTime)
        .isTrue();
    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(strings = {"413", "408"})
  void handsTheUploadsSubscriberItsErrorOnaThreadItsOwnDecisionDidNotInterrupt(String ending) throws Exception {
    CompletableFuture<Boolean> interruptedAtTheError = new CompletableFuture<>();
    BrokeredChain chain = blockedChain(ending, new CountDownLatch(1), interruptedAtTheError);

    upload(chain, ending);

    assertThat(interruptedAtTheError)
        .succeedsWithin(Duration.ofSeconds(WAIT_SECONDS))
        .isEqualTo(false);
  }

  @Test
  void closeReturnsWhileTheConsumerHoldsTheLineOfAnExchangeItsGapTimeoutCut() throws Exception {
    BatchPublisher silent = BatchPublisher.silentAfter("first".getBytes(StandardCharsets.UTF_8));
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.of(200, ScriptedHook.response(200, Map.of(), "")
            .headers(), silent)), EVERY)
        .withBodyGapTimeout(Duration.ofSeconds(1));
    CountDownLatch held = new CountDownLatch(1);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withSockets()
        .withConsumer(line -> {
          if (line.startsWith(FIRST + " failed-after-head")) {
            held.countDown();
            awaitThroughInterrupts(release);
          }
        }));
    Socket client = chain.socket();
    opened.add(client);
    BrokeredChain.write(client, post("first", 0));
    assertThat(held.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();

    CompletableFuture<Void> closing = CompletableFuture.runAsync(() -> closeUnchecked(chain));

    assertThat(closing)
        .succeedsWithin(Duration.ofSeconds(3));
  }

  @Test
  void answerTimeoutOfOneExchangePassesWhileTheConsumerHoldsTheLineOfAnother() throws Exception {
    CountDownLatch held = new CountDownLatch(1);
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> new CompletableFuture<>(), EVERY)
        .withAnswerTimeout(Duration.ofSeconds(1));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withSockets()
        .withConsumer(line -> {
          if (line.startsWith(FIRST + " refused=504")) {
            held.countDown();
            awaitThroughInterrupts(release);
          }
        }));
    Socket first = chain.socket();
    opened.add(first);
    BrokeredChain.write(first, post("first", 0));
    assertThat(held.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();

    int answered;
    try (Socket second = chain.socket()) {
      BrokeredChain.write(second, post("second", 0));
      answered = statusOf(second);
    }

    assertThat(answered)
        .isEqualTo(HttpStatus.GATEWAY_TIMEOUT_504);
    assertThat(chain.awaitExchangeLines(4))
        .containsOnlyOnce(
            FIRST + " brokered",
            FIRST + " refused=504 no brokered answer within its answer timeout",
            SECOND + " brokered",
            SECOND + " refused=504 no brokered answer within its answer timeout"
        );
  }

  @Test
  void interruptsAnUploadThreadTheClosePassedBeforeItWasKnown() throws Exception {
    CountDownLatch uploading = new CountDownLatch(1);
    CountDownLatch interrupted = new CountDownLatch(1);
    ScriptedHook hook = new ScriptedHook(request -> {
      request.body()
          .subscribe(blockingInOnSubscribe(interrupted));
      return new CompletableFuture<>();
    });
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, EVERY)))
        .withSockets()
        .withDecisionPause(state -> {
          if (state == BrokeredState.UPLOADING) {
            uploading.countDown();
            awaitThroughInterrupts(release);
          }
        }));
    Socket client = chain.socket();
    opened.add(client);
    BrokeredChain.write(client, post("first", 0));
    assertThat(uploading.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();

    chain.close();
    release.countDown();

    assertThat(interrupted.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    awaitThat(() -> chain.liveCalls(SENTINEL) == 0);
    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
  }

  @Test
  void handsTheUploadsSubscriberItsErrorUninterruptedThoughTheCloseInterruptedItsThread() throws Exception {
    CountDownLatch deciding = new CountDownLatch(1);
    CompletableFuture<Boolean> interruptedAtTheLine = new CompletableFuture<>();
    CompletableFuture<Boolean> interruptedAtTheError = new CompletableFuture<>();
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> blocked(request, "413", new CountDownLatch(1),
        interruptedAtTheError), EVERY)
        .withRequestBodyLimit(1024);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream))
        .withSockets()
        .withConsumer(line -> {
          if (line.startsWith(FIRST + " refused=413")) {
            deciding.countDown();
            interruptedAtTheLine.complete(awaitRememberingAnInterrupt(release));
          }
        }));
    try (Socket client = chain.socket()) {
      BrokeredChain.write(client, tooLarge());
      assertThat(deciding.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();

      chain.close();
      release.countDown();
    }

    assertThat(interruptedAtTheLine)
        .succeedsWithin(Duration.ofSeconds(WAIT_SECONDS))
        .isEqualTo(true);
    assertThat(interruptedAtTheError)
        .succeedsWithin(Duration.ofSeconds(WAIT_SECONDS))
        .isEqualTo(false);
  }

  @Test
  void closeEndsEveryExchangeWhileTheConsumerHoldsTheLineOfTheFirst() throws Exception {
    List<RecordingFuture> answers = List.of(new RecordingFuture(true), new RecordingFuture(true), new RecordingFuture(true));
    ScriptedHook hook = new ScriptedHook(request -> answers.get(Integer.parseInt(request.path()
        .substring("/v1/".length()))));
    CountDownLatch held = new CountDownLatch(1);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(BrokeredUpstream.sentinel(SENTINEL, hook, EVERY)))
        .withSockets()
        .withConsumer(line -> {
          if (line.endsWith(" failed-without-answer the sandbox proxy closed")) {
            held.countDown();
            awaitThroughInterrupts(release);
          }
        }));
    for (int index = 0; index < answers.size(); index++) {
      Socket client = chain.socket();
      opened.add(client);
      BrokeredChain.write(client, post(String.valueOf(index), 0));
    }
    awaitThat(() -> hook.calls() == answers.size());

    final CompletableFuture<Void> closing = CompletableFuture.runAsync(() -> closeUnchecked(chain));
    final boolean lineHeld = held.await(WAIT_SECONDS, TimeUnit.SECONDS);
    awaitThat(() -> cancelled(answers) == answers.size());
    long cancelledWhileHeld = cancelled(answers);
    release.countDown();

    assertThat(lineHeld)
        .isTrue();
    assertThat(cancelledWhileHeld)
        .isEqualTo(answers.size());
    assertThat(closing)
        .succeedsWithin(Duration.ofSeconds(WAIT_SECONDS));
  }

  private static long cancelled(List<RecordingFuture> answers) {
    return answers.stream()
        .filter(answer -> answer.cancelCalled()
            .getCount() == 0)
        .count();
  }

  private static Flow.Subscriber<ByteBuffer> blockingInOnSubscribe(CountDownLatch interrupted) {
    return new Flow.Subscriber<>() {
      @Override
      public void onSubscribe(Flow.Subscription subscription) {
        try {
          Thread.sleep(Duration.ofMinutes(1));
        } catch (InterruptedException woken) {
          interrupted.countDown();
        }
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

  private static boolean awaitRememberingAnInterrupt(CountDownLatch latch) {
    boolean interrupted = false;
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException remembered) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
    return interrupted;
  }

  private static String tooLarge() {
    return "POST http://" + SENTINEL + "/v1/first HTTP/1.1\r\nHost: " + SENTINEL + "\r\nTransfer-Encoding: chunked\r\n\r\n800\r\n"
        + "x".repeat(2048) + "\r\n";
  }

  private BrokeredChain blockedChain(String ending, CountDownLatch interrupted, CompletableFuture<Boolean> interruptedAtTheError)
      throws Exception {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> blocked(request, ending, interrupted, interruptedAtTheError),
        EVERY)
        .withRequestBodyLimit(1024);
    return chain(BrokeredChainSettings.of(List.of(upstream))
        .withIdleMillis(IDLE_MILLIS)
        .withSockets());
  }

  private CompletableFuture<BrokeredResponse> blocked(
      BrokeredRequest request,
      String ending,
      CountDownLatch interrupted,
      CompletableFuture<Boolean> interruptedAtTheError
  ) {
    request.body()
        .subscribe(subscriber(ending, interruptedAtTheError));
    try {
      release.await();
    } catch (InterruptedException woken) {
      interrupted.countDown();
    }
    return new CompletableFuture<>();
  }

  private static Flow.Subscriber<ByteBuffer> subscriber(String ending, CompletableFuture<Boolean> interruptedAtTheError) {
    return new Flow.Subscriber<>() {
      @Override
      public void onSubscribe(Flow.Subscription subscription) {
        subscription.request(Long.MAX_VALUE);
      }

      @Override
      public void onNext(ByteBuffer buffer) {
        if (ending.equals("subscriber")) {
          throw new IllegalStateException("the subscriber failed");
        }
      }

      @Override
      public void onError(Throwable failure) {
        interruptedAtTheError.complete(Thread.currentThread()
            .isInterrupted());
      }

      @Override
      public void onComplete() {
        return;
      }
    };
  }

  private static int upload(BrokeredChain chain, String ending) throws Exception {
    try (Socket client = chain.socket()) {
      if (ending.equals("413")) {
        BrokeredChain.write(client, tooLarge());
      } else {
        BrokeredChain.write(client, post("first", 10) + "hello");
      }
      if (ending.equals("gone")) {
        chain.awaitExchangeLines(1);
        return 0;
      }
      return statusOf(client);
    }
  }

  private static int statusOf(Socket client) throws Exception {
    HttpTester.Response response = HttpTester.parseResponse(HttpTester.from(client.getInputStream()));
    return response == null ? 0 : response.getStatus();
  }

  private static Server stoppingSoon() {
    Server server = SandboxProxyServer.newServer();
    QueuedThreadPool pool = (QueuedThreadPool) server.getThreadPool();
    pool.setStopTimeout(SHORT_STOP_MILLIS);
    return server;
  }

  private BrokeredChain chain(BrokeredChainSettings settings) throws Exception {
    BrokeredChain chain = BrokeredChain.start(settings);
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

  private static void awaitThroughInterrupts(CountDownLatch latch) {
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException swallowed) {
        continue;
      }
    }
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (!reached.getAsBoolean() && System.nanoTime() - deadline < 0) {
      Thread.sleep(5);
    }
  }

  private static String post(String name, int length) {
    return "POST http://" + SENTINEL + "/v1/" + name + " HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: " + length + "\r\n\r\n";
  }
}
