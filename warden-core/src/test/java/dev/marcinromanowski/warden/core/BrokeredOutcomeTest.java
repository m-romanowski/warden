package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.net.http.HttpHeaders;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Function;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredOutcomeTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final int RUNS = 1000;
  private static final int ORDERED_RUNS = 300;
  private static final long WAIT_SECONDS = 30;

  private final List<AutoCloseable> opened = new CopyOnWriteArrayList<>();

  @AfterEach
  @Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void close() throws Exception {
    for (AutoCloseable resource : opened.reversed()) {
      resource.close();
    }
  }

  @ParameterizedTest
  @EnumSource
  void decidesOneOutcomeWhenTheHookAnswersAtTheAnswerTimersInstantAndCancelsEveryLosingBody(TimerFires fires) throws Exception {
    assertTimerWinsAndEveryBodyIsCancelled(fires, body -> BatchPublisher.subscribedLater(1, body));
  }

  @ParameterizedTest
  @EnumSource
  void cancelsEveryLosingBodyWhosePublisherSleepsInSubscribeEvenWhenTheExchangeThreadWasInterrupted(TimerFires fires) throws Exception {
    assertTimerWinsAndEveryBodyIsCancelled(fires, BatchPublisher::sleepingInSubscribe);
  }

  @Test
  void answersWholeWhenTheAnswerTimerFiresBehindTheHead() throws Exception {
    HeldAnswerTimers timers = new HeldAnswerTimers();
    BlockingQueue<RecordingFuture> calls = new LinkedBlockingQueue<>();
    BrokeredChain chain = heldChain(timers, calls, state -> {
    });

    List<LocalConnector.LocalEndPoint> runs = new ArrayList<>();
    for (int run = 0; run < ORDERED_RUNS; run++) {
      runs.add(chain.open(post(run, 0)));
      PushedBody body = new PushedBody();
      nextOf(calls)
          .complete(ok(body));
      assertThat(body.awaitDemand())
          .isTrue();
      timers.fire();
      body.push("answered".getBytes(StandardCharsets.UTF_8));
      body.complete();
    }

    assertOneOutcomeEach(chain, runs, List.of(200));
  }

  private void assertTimerWinsAndEveryBodyIsCancelled(TimerFires fires, Function<byte[], BatchPublisher> bodies) throws Exception {
    HeldAnswerTimers timers = new HeldAnswerTimers();
    BlockingQueue<RecordingFuture> calls = new LinkedBlockingQueue<>();
    AtomicReference<Runnable> hookAnswers = new AtomicReference<>();
    Semaphore atTheHead = new Semaphore(0);
    BrokeredChain chain = heldChain(timers, calls, state -> {
      if (state == BrokeredState.HEAD) {
        atTheHead.release();
        if (fires == TimerFires.WITH_THE_ANSWER_IN_HAND) {
          joinThroughInterrupts(Thread.ofPlatform()
              .start(timers::fire));
        }
      } else if (state == BrokeredState.TIMED_OUT && fires == TimerFires.AS_THE_HOOK_ANSWERS) {
        hookAnswers.get()
            .run();
        atTheHead.acquireUninterruptibly();
      }
    });

    List<LocalConnector.LocalEndPoint> runs = new ArrayList<>();
    for (int run = 0; run < ORDERED_RUNS; run++) {
      runs.add(chain.open(post(run, 0)));
      RecordingFuture call = nextOf(calls);
      BatchPublisher body = bodies.apply("answered".getBytes(StandardCharsets.UTF_8));
      hookAnswers.set(() -> call.complete(ok(body)));
      if (fires != TimerFires.WITH_THE_ANSWER_IN_HAND) {
        timers.fire();
      }
      if (fires != TimerFires.AS_THE_HOOK_ANSWERS) {
        hookAnswers.get()
            .run();
      }
      assertThat(body.cancellation()
          .await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
    }

    assertOneOutcomeEach(chain, runs, List.of(504));
  }

  @ParameterizedTest
  @ValueSource(strings = {"502", "504", "close"})
  void decidesOneOutcomeWhileAnUploadDemandIsPending(String ending) throws Exception {
    CountDownLatch subscribed = new CountDownLatch(RUNS);
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> {
      BodyCollector collector = new BodyCollector();
      request.body()
          .subscribe(collector);
      subscribed.countDown();
      return ending.equals("502") ? CompletableFuture.supplyAsync(() -> {
        throw new IllegalStateException("failed");
      }, CompletableFuture.delayedExecutor(200, TimeUnit.MILLISECONDS)) : new CompletableFuture<>();
    }, BrokeredRoute.prefix("POST", "/v1/"))
        .withAnswerTimeout(Duration.ofSeconds(1))
        .withLiveCallLimit(1024);
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(upstream))
        .withDecisionPause(state -> pause()));
    opened.add(chain);

    List<LocalConnector.LocalEndPoint> runs = new ArrayList<>();
    for (int run = 0; run < RUNS; run++) {
      runs.add(chain.open(post(run, 10) + "hello"));
    }
    assertThat(subscribed.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
    if (ending.equals("close")) {
      Thread.sleep(100);
      chain.close();
    }

    assertOneOutcomeEach(chain, runs, ending.equals("close") ? List.of() : List.of(Integer.parseInt(ending)));
  }

  @Test
  void endsEveryInFlightExchangeWithTheClosedWordsAndLeavesOnlyHookStuckThreads() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch started = new CountDownLatch(3);
    BatchPublisher silent = BatchPublisher.silentAfter("first".getBytes(StandardCharsets.UTF_8));
    BrokeredUpstream before = BrokeredUpstream.sentinel("before.broker.invalid", request -> {
      started.countDown();
      try {
        Thread.sleep(Duration.ofMinutes(1));
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      return new CompletableFuture<>();
    }, BrokeredRoute.exact("POST", "/v1/x"));
    BrokeredUpstream after = BrokeredUpstream.sentinel("after.broker.invalid", request -> {
      started.countDown();
      return CompletableFuture.completedFuture(BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), silent));
    }, BrokeredRoute.exact("POST", "/v1/x"));
    BrokeredUpstream stuck = BrokeredUpstream.sentinel("stuck.broker.invalid", request -> {
      started.countDown();
      while (release.getCount() > 0) {
        try {
          release.await();
        } catch (InterruptedException swallowed) {
          continue;
        }
      }
      return new CompletableFuture<>();
    }, BrokeredRoute.exact("POST", "/v1/x"));
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(before, after, stuck)));
    try {
      for (String host : List.of("before.broker.invalid", "after.broker.invalid", "stuck.broker.invalid")) {
        chain.open("POST http://" + host + "/v1/x HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 0\r\n\r\n");
      }
      assertThat(started.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      long subscribed = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (silent.threads()
          .size() < 2 && System.nanoTime() - subscribed < 0) {
        Thread.sleep(10);
      }
      assertThat(silent.threads())
          .hasSizeGreaterThanOrEqualTo(2);

      chain.close();

      assertThat(chain.awaitExchangeLines(6))
          .contains(
              "HTTP POST http://before.broker.invalid/v1/x failed-without-answer the sandbox proxy closed",
              "HTTP POST http://after.broker.invalid/v1/x failed-after-head 200 the sandbox proxy closed",
              "HTTP POST http://stuck.broker.invalid/v1/x failed-without-answer the sandbox proxy closed"
          );
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (chain.aliveThreads()
          .size() > 1 && System.nanoTime() - deadline < 0) {
        Thread.sleep(10);
      }
      assertThat(chain.aliveThreads())
          .singleElement()
          .satisfies(thread -> assertThat(thread.getName())
              .startsWith("warden-brokered-exchange-"));
      assertThat(chain.liveCalls("stuck.broker.invalid"))
          .isOne();
      assertThat(chain.liveCalls("before.broker.invalid") + chain.liveCalls("after.broker.invalid"))
          .isZero();
    } finally {
      release.countDown();
    }
  }

  private static List<Integer> assertOneOutcomeEach(
      BrokeredChain chain,
      List<LocalConnector.LocalEndPoint> runs,
      List<Integer> statuses
  ) throws Exception {
    List<Integer> answered = new ArrayList<>();
    for (LocalConnector.LocalEndPoint run : runs) {
      run.waitUntilClosedOrIdleFor(WAIT_SECONDS, TimeUnit.SECONDS);
      String output = run.takeOutputString();
      assertThat(output.split("HTTP/1.1 ", -1).length - 1)
          .isLessThanOrEqualTo(1);
      HttpTester.Response response = HttpTester.parseResponse(output);
      answered.add(response == null ? 0 : response.getStatus());
    }
    int completed = (int) answered.stream()
        .filter(status -> status == HttpStatus.OK_200)
        .count();
    List<String> lines = chain.awaitExchangeLines(2 * runs.size() - completed);
    assertThat(lines)
        .hasSize(2 * runs.size() - completed);
    for (int run = 0; run < runs.size(); run++) {
      String subject = "HTTP POST http://" + SENTINEL + "/v1/run-" + run + " ";
      assertThat(lines)
          .filteredOn(line -> line.startsWith(subject))
          .hasSize(answered.get(run) == HttpStatus.OK_200 ? 1 : 2)
          .first()
          .isEqualTo(subject + "brokered");
    }
    assertThat(chain.callbacks()
        .completions()
        .values())
        .hasSize(runs.size())
        .containsOnly(1);
    assertThat(chain.callbacks()
        .thrown())
        .isEmpty();
    if (!statuses.isEmpty()) {
      assertThat(answered)
          .isSubsetOf(statuses);
    }
    return answered;
  }

  private BrokeredChain heldChain(
      HeldAnswerTimers timers,
      BlockingQueue<RecordingFuture> calls,
      Consumer<BrokeredState> beforeDecision
  ) throws Exception {
    BrokeredUpstream upstream = BrokeredUpstream.sentinel(SENTINEL, request -> {
      RecordingFuture call = new RecordingFuture(false);
      calls.add(call);
      return call;
    }, BrokeredRoute.prefix("POST", "/v1/"))
        .withAnswerTimeout(HeldAnswerTimers.ANSWER_TIMEOUT);
    BrokeredChain chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(upstream))
        .withServer(new Server(null, timers, null))
        .withDecisionPause(beforeDecision));
    opened.add(chain);
    return chain;
  }

  private static RecordingFuture nextOf(BlockingQueue<RecordingFuture> calls) throws InterruptedException {
    RecordingFuture call = calls.poll(WAIT_SECONDS, TimeUnit.SECONDS);
    assertThat(call)
        .isNotNull();
    return call;
  }

  private static BrokeredResponse ok(Flow.Publisher<List<ByteBuffer>> body) {
    return BrokeredResponse.of(200, HttpHeaders.of(Map.of(), (name, value) -> true), body);
  }

  private static void joinThroughInterrupts(Thread firing) {
    boolean interrupted = false;
    while (firing.isAlive()) {
      try {
        firing.join();
      } catch (InterruptedException woken) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void pause() {
    try {
      Thread.sleep(2);
    } catch (InterruptedException woken) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static String post(int run, int length) {
    return "POST http://" + SENTINEL + "/v1/run-" + run + " HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: " + length
        + "\r\nConnection: close\r\n\r\n";
  }
}
