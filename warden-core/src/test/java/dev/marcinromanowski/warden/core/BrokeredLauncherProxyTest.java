package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredLauncherProxyTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + "/v1/responses";
  private static final String PLACEHOLDER = "FAKE-DECOY-NOT-REAL-placeholder";
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");

  @TempDir
  private Path scratch;

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void proxyOfEachLauncherBrokersTheSentinelTheRequestBinds(ProxyConnector connector) throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "answer of the hook");
    List<String> lines = new CopyOnWriteArrayList<>();
    String bound;
    String unbound;
    try (SandboxProxyServer proxy = proxyOf(connector, "bound", List.of(upstream(hook)), lines)) {
      bound = connector.exchange(proxy, directory("bound"), post(SENTINEL));
      unbound = connector.exchange(proxy, directory("bound"), post("other.broker.invalid"));
    }

    assertThat(bound)
        .startsWith("HTTP/1.1 200 ")
        .contains("answer of the hook");
    assertThat(unbound)
        .startsWith("HTTP/1.1 403 ");
    assertThat(hook.calls())
        .isOne();
    assertThat(lines)
        .contains(
            SUBJECT + " brokered",
            "HTTP POST http://other.broker.invalid/v1/responses refused=403 a reserved name no brokered upstream binds"
        )
        .noneMatch(line -> line.contains(PLACEHOLDER));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void anyClientThatReachesTheProxyGetsTheHooksAnswerWithoutTheKeyOfThePayload(ProxyConnector connector) throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "answer of the hook");
    String answered;
    try (SandboxProxyServer proxy = proxyOf(connector, "open", List.of(upstream(hook)), new CopyOnWriteArrayList<>())) {
      answered = connector.exchange(proxy, directory("open"), "POST http://" + SENTINEL + "/v1/responses HTTP/1.1\r\nHost: " + SENTINEL
          + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }

    assertThat(answered)
        .startsWith("HTTP/1.1 200 ")
        .contains("answer of the hook");
    assertThat(hook.requests())
        .singleElement()
        .satisfies(request -> assertThat(request.headers()
            .firstValue("Authorization"))
            .isEmpty());
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void proxyOfaRequestWithoutTheBindingRefusesTheSentinelAnotherSessionBinds(ProxyConnector connector) throws Exception {
    ScriptedHook hook = ScriptedHook.answering(200, "answer of the hook");
    List<String> lines = new CopyOnWriteArrayList<>();
    String without;
    String with;
    try (
        SandboxProxyServer binding = proxyOf(connector, "with", List.of(upstream(hook)), new CopyOnWriteArrayList<>());
        SandboxProxyServer plain = proxyOf(connector, "without", List.of(), lines)
    ) {
      without = connector.exchange(plain, directory("without"), post(SENTINEL));
      with = connector.exchange(binding, directory("with"), post(SENTINEL));
    }

    assertThat(without)
        .startsWith("HTTP/1.1 403 ");
    assertThat(with)
        .startsWith("HTTP/1.1 200 ");
    assertThat(hook.calls())
        .isOne();
    assertThat(lines)
        .contains(SUBJECT + " refused=403 a reserved name no brokered upstream binds");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void closeOfTheProxyCancelsTheOpenAnswerAndInterruptsaHookThatOutlivedItsTimeout(ProxyConnector connector) throws Exception {
    RecordingFuture open = new RecordingFuture(true);
    CountDownLatch interrupts = new CountDownLatch(2);
    BrokeredUpstream outlived = BrokeredUpstream.sentinel("outlived.broker.invalid", request -> {
      while (interrupts.getCount() > 0) {
        try {
          Thread.sleep(Duration.ofMinutes(1));
        } catch (InterruptedException swallowed) {
          interrupts.countDown();
        }
      }
      return new CompletableFuture<>();
    }, RESPONSES)
        .withAnswerTimeout(Duration.ofSeconds(1));
    ScriptedHook hook = new ScriptedHook(request -> open);
    List<String> lines = new CopyOnWriteArrayList<>();
    String timedOut;
    long leftBeforeTheClose;
    ProxyConversation conversation;
    try (SandboxProxyServer proxy = proxyOf(connector, "open", List.of(upstream(hook), outlived), lines)) {
      timedOut = connector.exchange(proxy, directory("open"), post("outlived.broker.invalid"));
      conversation = connector.open(proxy, directory("open"));
      conversation.send(post(SENTINEL));
      awaitThat(() -> hook.calls() == 1 && interrupts.getCount() == 1);
      leftBeforeTheClose = interrupts.getCount();
    }
    conversation.close();

    assertThat(timedOut)
        .startsWith("HTTP/1.1 504 ");
    assertThat(leftBeforeTheClose)
        .isOne();
    assertThat(interrupts.await(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(open.cancelCalled()
        .await(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(lines)
        .contains(SUBJECT + " failed-without-answer the sandbox proxy closed");
  }

  private SandboxProxyServer proxyOf(ProxyConnector connector, String name, List<BrokeredUpstream> upstreams, List<String> lines)
      throws IOException {
    Path directory = Files.createDirectories(directory(name));
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(directory.toRealPath())
        .logFile(directory.resolve("launch.log")
            .toFile());
    upstreams.forEach(builder::brokeredUpstream);
    SandboxLaunchRequest request = builder.build();
    return switch (connector) {
      case TCP -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), lines::add)
          .startProxy(request, ProxySinks.over(lines::add));
      case UNIX_DOMAIN -> BwrapSandboxedProcessLauncher.startProxy(request, directory, CloseDiagnostics.over(lines::add));
    };
  }

  private Path directory(String name) {
    return scratch.resolve(name);
  }

  private static BrokeredUpstream upstream(ScriptedHook hook) {
    return BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES);
  }

  private static String post(String host) {
    return "POST http://" + host + "/v1/responses HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer " + PLACEHOLDER
        + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (!reached.getAsBoolean() && System.nanoTime() - deadline < 0) {
      Thread.sleep(2);
    }
  }
}
