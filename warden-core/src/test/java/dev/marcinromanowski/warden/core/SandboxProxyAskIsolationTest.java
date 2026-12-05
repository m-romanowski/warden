package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(60)
class SandboxProxyAskIsolationTest {

  private static final int BLOCKED_ASKS = 250;
  private static final Duration ANSWER_WITHIN = Duration.ofSeconds(5);
  private static final int LOOKUPS_UNDER_WAY = 150;
  private static final int TIMED_OUT_ASKS = 500;

  @Test
  void answersAnAllowedRequestWithinTheAskTimeoutWhileBlockingHandlersHoldTheirAsks(@TempDir Path socketDirectory)
      throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    NetworkAskHandler blocking = request -> {
      try {
        release.await();
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      return CompletableFuture.completedFuture(Decision.ALLOW);
    };
    String previous = System.getProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
    System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, "1");
    ExecutorService clients = Executors.newFixedThreadPool(BLOCKED_ASKS + 1);
    String allowedHead;
    long allowedMillis;
    long askedMillis;
    List<String> askedHeads = new ArrayList<>();
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("allowed.example", "needs no ask")),
            Optional.of(blocking),
            line -> {
            },
            (host, port, context, promise) -> promise.succeeded(
                List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), upstream.port()))
            )
        )
    ) {
      long start = System.nanoTime();
      List<Future<String>> asked = new ArrayList<>();
      for (int i = 0; i < BLOCKED_ASKS; i++) {
        asked.add(clients.submit(() -> head(proxy, socketDirectory, "asked.example")));
      }
      allowedHead = clients.submit(() -> head(proxy, socketDirectory, "allowed.example"))
          .get();
      allowedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      for (Future<String> each : asked) {
        askedHeads.add(each.get());
      }
      askedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    } finally {
      release.countDown();
      clients.shutdownNow();
      if (previous == null) {
        System.clearProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
      } else {
        System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, previous);
      }
    }

    assertThat(allowedHead)
        .startsWith("HTTP/1.1 200 ");
    assertThat(askedHeads)
        .hasSize(BLOCKED_ASKS)
        .allMatch(head -> head.startsWith("HTTP/1.1 403 "));
    assertThat(List.of(allowedMillis, askedMillis))
        .allMatch(millis -> millis < ANSWER_WITHIN.toMillis());
  }

  @ParameterizedTest
  @ValueSource(strings = {"GET http://slow-%d.example/ HTTP/1.1\r\nHost: slow-%<d.example\r\n\r\n",
      "CONNECT slow-%d.example:443 HTTP/1.1\r\nHost: slow-%<d.example:443\r\n\r\n"})
  void answersAnAllowedRequestWhileOtherAllowedRequestsHoldSlowLookups(String slowRequest, @TempDir Path socketDirectory)
      throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch looking = new CountDownLatch(LOOKUPS_UNDER_WAY);
    List<ProxyConversation> held = new ArrayList<>();
    String allowedHead;
    long allowedMillis;
    try (
        RecordingUpstream upstream = RecordingUpstream.start();
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(NetworkRule.allowHost("*", "every host")),
            Optional.empty(),
            line -> {
            },
            (host, port, context, promise) -> {
              if (host.startsWith("slow-")) {
                looking.countDown();
                awaitQuietly(release);
              }
              promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), upstream.port())));
            }
        )
    ) {
      try {
        for (int i = 0; i < BLOCKED_ASKS; i++) {
          ProxyConversation conversation = ProxyConnector.TCP.open(proxy, socketDirectory);
          held.add(conversation);
          conversation.send(slowRequest.formatted(i));
        }
        assertThat(looking.await(10, TimeUnit.SECONDS))
            .isTrue();
        long start = System.nanoTime();
        allowedHead = head(proxy, socketDirectory, "fast.example");
        allowedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      } finally {
        release.countDown();
        for (ProxyConversation conversation : held) {
          conversation.close();
        }
      }
    }

    assertThat(allowedHead)
        .startsWith("HTTP/1.1 200 ");
    assertThat(allowedMillis)
        .isLessThan(ANSWER_WITHIN.toMillis());
  }

  @ParameterizedTest
  @ValueSource(strings = {"GET http://asked.example/ HTTP/1.1\r\nHost: asked.example\r\nConnection: close\r\n\r\n",
      "CONNECT asked.example:443 HTTP/1.1\r\nHost: asked.example:443\r\n\r\n"})
  void timesAnUnansweredAskOutOnTimeWithoutLookingItsHostUp(String request, @TempDir Path socketDirectory)
      throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    List<String> lookups = new CopyOnWriteArrayList<>();
    String previous = System.getProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
    System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, "1");
    String response;
    long millis;
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            socketDirectory,
            List.of(),
            Optional.of(asked -> new CompletableFuture<>()),
            line -> {
            },
            (host, port, context, promise) -> {
              lookups.add(host);
              awaitQuietly(release);
              promise.failed(new UnknownHostException(host));
            }
        )
    ) {
      long start = System.nanoTime();
      response = ProxyConnector.TCP.exchange(proxy, socketDirectory, request);
      millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    } finally {
      release.countDown();
      if (previous == null) {
        System.clearProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
      } else {
        System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, previous);
      }
    }

    assertThat(response)
        .startsWith("HTTP/1.1 403 ");
    assertThat(millis)
        .isLessThan(ANSWER_WITHIN.toMillis());
    assertThat(lookups)
        .isEmpty();
  }

  @Test
  void closingAnswersaPendingAskWithDenyAndEndsTheFutureItsHandlerReturned() throws Exception {
    CompletableFuture<Decision> handed = new CompletableFuture<>();
    CountDownLatch asked = new CountDownLatch(1);
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.of(request -> {
      asked.countDown();
      return handed;
    }), "proxy-test");
    CompletableFuture<Decision> decision = decisions.decide(CanonicalHost.of("asked.example"), 443);
    assertThat(asked.await(5, TimeUnit.SECONDS))
        .isTrue();

    decisions.close();

    assertThat(decision)
        .succeedsWithin(ANSWER_WITHIN)
        .isEqualTo(Decision.DENY);
    assertThat(handed)
        .failsWithin(ANSWER_WITHIN)
        .withThrowableOfType(CancellationException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"throws", "hands back nothing", "answers nothing", "hands back a failure"})
  void answersAnAskWhoseHandlerFailsWithDeny(String failure) {
    NetworkAskHandler failing = request -> switch (failure) {
      case "throws" -> throw new IllegalStateException("the handler fails");
      case "hands back nothing" -> null;
      case "answers nothing" -> CompletableFuture.completedFuture(null);
      default -> CompletableFuture.failedFuture(new IllegalStateException("the answer fails"));
    };
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.of(failing), "proxy-test");

    assertThat(decisions.decide(CanonicalHost.of("asked.example"), 443))
        .succeedsWithin(ANSWER_WITHIN)
        .isEqualTo(Decision.DENY);
  }

  @Test
  void cancelsTheFutureaHandlerHandsBackOnceClosingHasBegun() throws Exception {
    CompletableFuture<Decision> handed = new CompletableFuture<>();
    CountDownLatch asked = new CountDownLatch(1);
    CountDownLatch closed = new CountDownLatch(1);
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.of(request -> {
      asked.countDown();
      awaitThroughInterrupts(closed);
      return handed;
    }), "proxy-test");
    CompletableFuture<Decision> decision = decisions.decide(CanonicalHost.of("asked.example"), 443);
    assertThat(asked.await(5, TimeUnit.SECONDS))
        .isTrue();

    decisions.close();

    assertThat(decision)
        .succeedsWithin(ANSWER_WITHIN)
        .isEqualTo(Decision.DENY);
    closed.countDown();
    assertThat(handed)
        .failsWithin(ANSWER_WITHIN)
        .withThrowableOfType(CancellationException.class);
  }

  @Test
  void endsEveryTimedOutAskAtItsTimeoutCancellingTheFutureItsHandlerReturned() throws InterruptedException {
    List<CompletableFuture<Decision>> handed = new CopyOnWriteArrayList<>();
    String previous = System.getProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
    System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, "1");
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.of(request -> {
      CompletableFuture<Decision> answer = new CompletableFuture<>();
      handed.add(answer);
      return answer;
    }), "proxy-test");
    try {
      List<CompletableFuture<Decision>> timedOut = new ArrayList<>();
      for (int i = 0; i < TIMED_OUT_ASKS; i++) {
        timedOut.add(decisions.decide(CanonicalHost.of("asked-" + i + ".example"), 443));
      }

      assertThat(timedOut)
          .allSatisfy(decision -> assertThat(decision)
              .succeedsWithin(ANSWER_WITHIN)
              .isEqualTo(Decision.DENY));
      long deadline = System.nanoTime() + ANSWER_WITHIN.toNanos();
      while ((decisions.pendingCount() > 0 || !handed.stream()
          .allMatch(CompletableFuture::isDone)) && System.nanoTime() < deadline) {
        Thread.sleep(10);
      }
      assertThat(handed)
          .hasSize(TIMED_OUT_ASKS)
          .allMatch(CompletableFuture::isCancelled);
      assertThat(decisions.pendingCount())
          .isZero();
    } finally {
      decisions.close();
      if (previous == null) {
        System.clearProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
      } else {
        System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, previous);
      }
    }
  }

  @Test
  void interruptsaHandlerThatBlocksInsideItsAskAtTheAskTimeoutNotAtClose() throws InterruptedException {
    CountDownLatch never = new CountDownLatch(1);
    CountDownLatch interrupted = new CountDownLatch(1);
    String previous = System.getProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
    System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, "1");
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.of(request -> {
      try {
        never.await();
      } catch (InterruptedException atTheTimeout) {
        interrupted.countDown();
      }
      return CompletableFuture.completedFuture(Decision.ALLOW);
    }), "proxy-test");
    try {
      assertThat(decisions.decide(CanonicalHost.of("asked.example"), 443))
          .succeedsWithin(ANSWER_WITHIN)
          .isEqualTo(Decision.DENY);

      assertThat(interrupted.await(ANSWER_WITHIN.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
    } finally {
      decisions.close();
      if (previous == null) {
        System.clearProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY);
      } else {
        System.setProperty(SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY, previous);
      }
    }
  }

  @Test
  void keepsNoDecisionPendingOnceItIsAnswered() throws InterruptedException {
    NetworkDecisions decisions = new NetworkDecisions(
        List.of(), Optional.of(request -> CompletableFuture.completedFuture(Decision.ALLOW)), "proxy-test"
    );
    List<CompletableFuture<Decision>> answered = new ArrayList<>();
    for (int i = 0; i < 50; i++) {
      answered.add(decisions.decide(CanonicalHost.of("asked-" + i + ".example"), 443));
    }

    assertThat(answered)
        .allSatisfy(decision -> assertThat(decision)
            .succeedsWithin(ANSWER_WITHIN)
            .isEqualTo(Decision.ALLOW));
    long deadline = System.nanoTime() + ANSWER_WITHIN.toNanos();
    while (decisions.pendingCount() > 0 && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    assertThat(decisions.pendingCount())
        .isZero();
  }

  @Test
  void answersaDecisionAskedAfterClosingWithDenyWithoutAsking() {
    List<String> asked = new CopyOnWriteArrayList<>();
    NetworkDecisions decisions = new NetworkDecisions(List.of(), Optional.of(request -> {
      asked.add(request.host());
      return CompletableFuture.completedFuture(Decision.ALLOW);
    }), "proxy-test");
    decisions.close();

    CompletableFuture<Decision> decision = decisions.decide(CanonicalHost.of("asked.example"), 443);

    assertThat(decision)
        .succeedsWithin(ANSWER_WITHIN)
        .isEqualTo(Decision.DENY);
    assertThat(asked)
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"GET http://asked.example/ HTTP/1.1\r\nHost: asked.example\r\n\r\n",
      "CONNECT asked.example:443 HTTP/1.1\r\nHost: asked.example:443\r\n\r\n"})
  void closingTheProxyEndsTheFutureaHandlerReturnedForaPendingAskOnEitherPath(String request, @TempDir Path socketDirectory)
      throws Exception {
    CompletableFuture<Decision> handed = new CompletableFuture<>();
    CountDownLatch asked = new CountDownLatch(1);
    SandboxProxyServer proxy = ProxyConnector.TCP.start(
        socketDirectory,
        List.of(),
        Optional.of(ask -> {
          asked.countDown();
          return handed;
        }),
        line -> {
        },
        (host, port, context, promise) -> promise.failed(new UnknownHostException(host))
    );
    try (ProxyConversation conversation = ProxyConnector.TCP.open(proxy, socketDirectory)) {
      conversation.send(request);
      assertThat(asked.await(5, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      proxy.close();
    }

    assertThat(handed)
        .failsWithin(ANSWER_WITHIN)
        .withThrowableOfType(CancellationException.class);
  }

  private static void awaitThroughInterrupts(CountDownLatch release) {
    boolean interrupted = false;
    while (release.getCount() > 0) {
      try {
        release.await();
      } catch (InterruptedException interruption) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitQuietly(CountDownLatch release) {
    try {
      release.await();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static String head(SandboxProxyServer proxy, Path socketDirectory, String host) throws Exception {
    try (ProxyConversation conversation = ProxyConnector.TCP.open(proxy, socketDirectory)) {
      conversation.send("GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
      return conversation.readHead();
    }
  }
}
