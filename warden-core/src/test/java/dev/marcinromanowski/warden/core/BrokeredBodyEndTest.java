package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.net.http.HttpHeaders;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredBodyEndTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + "/v1/responses";
  private static final String POST = "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
      + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  private static final long WAIT_SECONDS = 5;

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();
  private final BatchPublisher body = BatchPublisher.of("answered".getBytes(StandardCharsets.UTF_8));

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @Test
  void throwBeforeTheHeadAnswers502AndCancelsTheBodyInHandOnce() throws Exception {
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(body)))
        .withDecisionPause(state -> {
          if (state == BrokeredState.HEAD) {
            throw new IllegalStateException(OneThrow.WORDS);
          }
        }));

    String received = received(chain);

    assertThat(received)
        .startsWith("HTTP/1.1 502 ")
        .doesNotContain(OneThrow.WORDS);
    assertThat(List.of(body.subscriptions(), body.cancellations(), chain.liveCalls(SENTINEL)))
        .containsExactly(1, 1, 0);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + " refused=502 the brokered answer failed");
  }

  @ParameterizedTest
  @EnumSource
  void throwBehindTheHeadsDecisionCutsTheAnswerAndSubscribesToTheBodyOnce(ThrowsAt place) throws Exception {
    OneThrow throwing = new OneThrow(place);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(body)))
        .withServer(new ThrowingServer(throwing, new ThrowingGapTimers(throwing))));

    String received = received(chain);

    if (place == ThrowsAt.THE_HEADS_WRITE) {
      assertThat(received)
          .isEmpty();
    } else {
      assertThat(received)
          .startsWith("HTTP/1.1 200 ")
          .doesNotContain(OneThrow.WORDS)
          .doesNotEndWith(StreamClient.LAST_CHUNK);
    }
    assertThat(List.of(body.subscriptions(), body.cancellations(), chain.liveCalls(SENTINEL)))
        .containsExactly(1, place == ThrowsAt.THE_LAST_WRITE ? 0 : 1, 0);
    assertThat(chain.awaitExchangeLines(2))
        .containsExactly(SUBJECT + " brokered", SUBJECT + switch (place) {
          case THE_HEADS_WRITE -> " failed-without-answer the client's connection ended";
          case THE_FIRST_GAP, THE_BATCHS_WRITE -> " failed-after-head 200 the brokered answer stopped";
          case THE_LAST_WRITE -> " failed-after-head 200 the client's connection ended";
        });
    assertThat(chain.callbacks()
        .completions()
        .values())
        .containsExactly(1);
  }

  @Test
  void throwAtTheWriteOfaTimeoutsAnswerEndsTheConnectionAndGivesTheLiveCallBack() throws Exception {
    HeldAnswerTimers timers = new HeldAnswerTimers();
    CountDownLatch called = new CountDownLatch(1);
    BrokeredUpstream silent = BrokeredUpstream.sentinel(SENTINEL, request -> {
      called.countDown();
      return new CompletableFuture<>();
    }, BrokeredRoute.exact("POST", "/v1/responses"))
        .withAnswerTimeout(HeldAnswerTimers.ANSWER_TIMEOUT);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(silent))
        .withServer(new ThrowingServer(new OneThrow(ThrowsAt.THE_LAST_WRITE), timers)));

    LocalConnector.LocalEndPoint client = chain.open(POST);
    assertThat(called.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    timers.fire();

    assertThat(ended(chain, client))
        .isTrue();
    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
  }

  @Test
  void timerWhoseCancelThrowsKeepsNoBodyInHand() throws Exception {
    ScheduledExecutorScheduler timers = new ScheduledExecutorScheduler() {
      @Override
      public Task schedule(Runnable task, long delay, TimeUnit unit) {
        if (unit.toMillis(delay) != HeldAnswerTimers.ANSWER_TIMEOUT.toMillis()) {
          return super.schedule(task, delay, unit);
        }
        return () -> {
          throw new IllegalStateException(OneThrow.WORDS);
        };
      }
    };
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(body)
            .withAnswerTimeout(HeldAnswerTimers.ANSWER_TIMEOUT)))
        .withServer(new Server(null, timers, null)));

    received(chain);

    assertThat(List.of(body.subscriptions(), body.cancellations(), chain.liveCalls(SENTINEL)))
        .containsExactly(1, 1, 0);
  }

  @Test
  void callbackThatThrowsGivesTheLiveCallBack() throws Exception {
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(body)))
        .withServer(new Server() {
          @Override
          public boolean handle(Request request, Response response, Callback callback) throws Exception {
            return super.handle(request, response, new Callback() {
              @Override
              public void succeeded() {
                callback.succeeded();
                throw new IllegalStateException(OneThrow.WORDS);
              }

              @Override
              public void failed(Throwable failure) {
                callback.failed(failure);
              }
            });
          }
        }));

    String received = received(chain);

    assertThat(received)
        .contains("answered")
        .endsWith(StreamClient.LAST_CHUNK);
    assertThat(chain.liveCalls(SENTINEL))
        .isZero();
  }

  @Test
  void answerThatComesAfterTheCloseHasItsBodySubscribedAndCancelledOnce() throws Exception {
    RecordingFuture late = new RecordingFuture(false);
    CountDownLatch called = new CountDownLatch(1);
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(BrokeredUpstream.sentinel(SENTINEL, request -> {
      called.countDown();
      return late;
    }, BrokeredRoute.exact("POST", "/v1/responses")))));

    LocalConnector.LocalEndPoint client = chain.open(POST);
    assertThat(called.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    chain.close();
    assertThat(ended(chain, client))
        .isTrue();
    late.complete(ok(body));

    assertThat(body.cancellation()
        .await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    assertThat(List.of(body.subscriptions(), body.cancellations()))
        .containsExactly(1, 1);
  }

  @Test
  void secondSubscriptionThataPublisherGivesIsCancelledAndTheFirstOneStillAnswers() throws Exception {
    BatchPublisher second = BatchPublisher.of("never".getBytes(StandardCharsets.UTF_8));
    BrokeredChain chain = chain(BrokeredChainSettings.of(List.of(upstream(subscriber -> {
      body.subscribe(subscriber);
      second.subscribe(subscriber);
    }))));

    String received = received(chain);

    assertThat(received)
        .startsWith("HTTP/1.1 200 ")
        .contains("answered")
        .doesNotContain("never")
        .endsWith(StreamClient.LAST_CHUNK);
    assertThat(List.of(body.cancellations(), second.cancellations()))
        .containsExactly(0, 1);
  }

  private String received(BrokeredChain chain) throws Exception {
    LocalConnector.LocalEndPoint client = chain.open(POST);
    assertThat(ended(chain, client))
        .isTrue();
    return client.takeOutputString();
  }

  private static boolean ended(BrokeredChain chain, LocalConnector.LocalEndPoint client) throws InterruptedException {
    client.waitUntilClosedOrIdleFor(WAIT_SECONDS, TimeUnit.SECONDS);
    for (Thread thread : chain.aliveThreads()) {
      thread.join(TimeUnit.SECONDS.toMillis(WAIT_SECONDS));
    }
    return !client.isOpen();
  }

  private static BrokeredUpstream upstream(Flow.Publisher<List<ByteBuffer>> given) {
    return BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(ok(given)),
        BrokeredRoute.exact("POST", "/v1/responses"))
        .withBodyGapTimeout(ThrowingGapTimers.GAP_TIMEOUT);
  }

  private static BrokeredResponse ok(Flow.Publisher<List<ByteBuffer>> given) {
    return BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), given);
  }

  private BrokeredChain chain(BrokeredChainSettings settings) throws Exception {
    BrokeredChain chain = BrokeredChain.start(settings);
    opened.add(chain);
    return chain;
  }
}
