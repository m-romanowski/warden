package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxLimits;
import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxProxyThreadPoolTest {

  private static final List<NetworkRule> RULES = List.of(
      NetworkRule.allowHost("allowed.example", "allowed"),
      NetworkRule.allowHost("held.example", "allowed, never answers"),
      new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied")
  );
  private static final String DENIED = "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n";
  private static final String ALLOWED = "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
  private static final String HELD_UPLOAD = "POST http://held.example/ HTTP/1.1\r\nHost: held.example\r\nContent-Length: 100\r\n\r\n0123456789";
  private static final int POOL_THREADS = 32;
  private static final int FIXED_THREADS = 6;
  private static final int BURST = 200;
  private static final long SLOW_LINE_MILLIS = 300;
  private static final int CLIENTS = 32;
  private static final int REQUESTS_EACH = 20;
  private static final int HELD_UPLOADS = 32;
  private static final long ANSWER_MILLIS = 5_000;
  private static final long SAMPLE_MILLIS = 10;
  private static final long WAIT_MILLIS = 10_000;
  private static final long SLOW_REFUSAL_LINE_MILLIS = 500;

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void runsTheSessionOnaBoundedPoolWhenItsLineConsumerIsSlow(ProxyConnector connector, @TempDir Path directory) throws Exception {
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    Consumer<String> slow = line -> {
      if (line.contains("decision=")) {
        sleepQuietly(SLOW_LINE_MILLIS);
      }
    };
    Server server = SandboxProxyServer.newServer();
    try (SandboxProxyServer proxy = connector.start(directory, RULES, Optional.empty(), slow, NowhereResolver.resolver(), server);
        Held held = new Held()) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      AtomicBoolean sampling = new AtomicBoolean(true);
      AtomicInteger most = new AtomicInteger();
      final Thread sampler = Thread.ofPlatform()
          .start(() -> sample(threads, sampling, most));
      awaitThat(() -> most.get() > 0);
      final int base = threads.getThreadCount();
      List<ProxyConversation> burst = new ArrayList<>();
      for (int each = 0; each < BURST; each++) {
        ProxyConversation conversation = held.add(accepted.next(() -> connector.open(proxy, directory)));
        conversation.send(DENIED);
        burst.add(conversation);
      }
      List<String> answers = new ArrayList<>();
      for (ProxyConversation conversation : burst) {
        answers.add(statusLine(conversation.input()));
      }
      sampling.set(false);
      sampler.join();

      assertThat(answers)
          .hasSize(BURST)
          .containsOnly("HTTP/1.1 403 Forbidden");
      assertThat(most.get() - base)
          .isLessThanOrEqualTo(POOL_THREADS + FIXED_THREADS);
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {SandboxLimits.MIN_PROXY_THREADS, SandboxLimits.DEFAULT_PROXY_THREADS})
  @Timeout(value = 180, unit = TimeUnit.SECONDS)
  void answersEveryRefusalBehindaSlowLineConsumerAtThePoolItIsGiven(int poolThreads, @TempDir Path directory) throws Exception {
    Consumer<String> slow = line -> {
      if (line.startsWith("refused=connection-cap")) {
        sleepQuietly(SLOW_REFUSAL_LINE_MILLIS);
      }
    };
    Server server = SandboxProxyServer.newServer(poolThreads);
    try (SandboxProxyServer proxy = ProxyConnector.TCP.start(directory, RULES, Optional.empty(), slow,
        ProxyAssembly.of(NowhereResolver.resolver(), server)
            .withProxyConnections(1));
        Held held = new Held()) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      final ProxyConversation served = held.add(accepted.next(() -> ProxyConnector.TCP.open(proxy, directory)));
      awaitThat(() -> proxy.budget()
          .servedCount() == 1);
      long started = System.nanoTime();
      List<ProxyConversation> refused = new ArrayList<>();
      for (int each = 0; each < SessionBudget.REFUSING; each++) {
        refused.add(held.add(accepted.next(() -> ProxyConnector.TCP.open(proxy, directory))));
      }
      List<String> answers = new ArrayList<>();
      for (ProxyConversation conversation : refused) {
        answers.add(statusLine(conversation.input()));
      }
      long refusedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
      served.send(DENIED);
      final String servedAnswer = statusLine(served.input());
      System.out.println("REFUSALS pool=" + poolThreads + " refusals=" + answers.size() + " millis=" + refusedMillis);

      assertThat(answers)
          .hasSize(SessionBudget.REFUSING)
          .containsOnly("HTTP/1.1 503 Service Unavailable");
      assertThat(refusedMillis)
          .isLessThan(SessionBudget.REFUSING * SLOW_REFUSAL_LINE_MILLIS);
      assertThat(servedAnswer)
          .isEqualTo("HTTP/1.1 403 Forbidden");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void forwardsOnTheSessionPoolWithNoClientPoolOfItsOwn(ProxyConnector connector, @TempDir Path directory) throws Exception {
    Set<Long> before = threadIds();
    try (CapOrigin held = CapOrigin.silent();
        SandboxProxyServer proxy = connector.startOnItsOwnServer(directory, RULES, NoOp::ignore, held.resolver());
        Held clients = new Held()) {
      for (int each = 0; each < HELD_UPLOADS; each++) {
        clients.add(connector.open(proxy, directory))
            .send(HELD_UPLOAD);
      }
      awaitThat(() -> held.accepted() >= HELD_UPLOADS);

      assertThat(held.accepted())
          .isGreaterThanOrEqualTo(HELD_UPLOADS);
      assertThat(Thread.getAllStackTraces()
          .keySet()
          .stream()
          .filter(thread -> !before.contains(thread.threadId()))
          .map(Thread::getName)
          .filter(name -> name.startsWith("proxy-client")))
          .isEmpty();
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void startsNoThreadThatKeepsTheJvmAliveWhileItForwards(ProxyConnector connector, @TempDir Path directory) throws Exception {
    Set<Long> before = threadIds();
    try (CapOrigin answering = CapOrigin.answering();
        SandboxProxyServer proxy = connector.startOnItsOwnServer(directory, RULES, NoOp::ignore, answering.resolver());
        Held clients = new Held()) {
      ProxyConversation conversation = clients.add(connector.open(proxy, directory));
      conversation.send(ALLOWED);
      String head = conversation.readHead();
      List<Thread> started = Thread.getAllStackTraces()
          .keySet()
          .stream()
          .filter(thread -> !before.contains(thread.threadId()))
          .toList();

      assertThat(head)
          .startsWith("HTTP/1.1 200 ");
      assertThat(started)
          .filteredOn(thread -> !thread.isDaemon())
          .extracting(Thread::getName)
          .isEmpty();
      assertThat(started)
          .extracting(Thread::getName)
          .anyMatch(name -> name.startsWith("warden-proxy-scheduler"))
          .anyMatch(name -> name.startsWith("warden-proxy-client-scheduler"));
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 180, unit = TimeUnit.SECONDS)
  void answersEveryForwardRequestPromptlyUnderLoadWithUploadsHeld(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    try (CapOrigin answering = CapOrigin.answering();
        CapOrigin silent = CapOrigin.silent();
        SandboxProxyServer proxy = connector.startOnItsOwnServer(directory, RULES, NoOp::ignore,
            routed(answering.resolver(), silent.resolver()));
        Held clients = new Held()) {
      for (int each = 0; each < HELD_UPLOADS; each++) {
        clients.add(connector.open(proxy, directory))
            .send(HELD_UPLOAD);
      }
      awaitThat(() -> silent.accepted() >= HELD_UPLOADS);
      List<Long> answeredMillis = new CopyOnWriteArrayList<>();
      List<String> failures = new CopyOnWriteArrayList<>();
      List<Thread> loaders = new ArrayList<>();
      for (int each = 0; each < CLIENTS; each++) {
        ProxyConversation conversation = clients.add(connector.open(proxy, directory));
        loaders.add(Thread.ofPlatform()
            .start(() -> load(conversation, answeredMillis, failures)));
      }
      for (Thread loader : loaders) {
        loader.join();
      }

      assertThat(failures)
          .isEmpty();
      assertThat(answeredMillis)
          .hasSize(CLIENTS * REQUESTS_EACH)
          .allMatch(millis -> millis <= ANSWER_MILLIS);
    }
  }

  private static void load(ProxyConversation conversation, List<Long> answeredMillis, List<String> failures) {
    try {
      for (int each = 0; each < REQUESTS_EACH; each++) {
        final long sent = System.nanoTime();
        conversation.send(ALLOWED);
        String head = conversation.readHead();
        conversation.input()
            .readNBytes(2);
        if (!head.startsWith("HTTP/1.1 200 ")) {
          failures.add(head);
          return;
        }
        answeredMillis.add(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - sent));
      }
    } catch (IOException failed) {
      failures.add(failed.toString());
    }
  }

  private static SocketAddressResolver routed(SocketAddressResolver answering, SocketAddressResolver silent) {
    return (host, port, context, promise) -> {
      SocketAddressResolver chosen = host.startsWith("held") ? silent : answering;
      chosen.resolve(host, port, context, promise);
    };
  }

  private static Set<Long> threadIds() {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .map(Thread::threadId)
        .collect(Collectors.toSet());
  }

  private static void sample(ThreadMXBean threads, AtomicBoolean sampling, AtomicInteger most) {
    while (sampling.get()) {
      most.accumulateAndGet(threads.getThreadCount(), Math::max);
      sleepQuietly(SAMPLE_MILLIS);
    }
  }

  private static String statusLine(InputStream input) throws IOException {
    StringBuilder line = new StringBuilder();
    int next;
    while ((next = input.read()) >= 0 && next != '\r' && next != '\n') {
      line.append((char) next);
    }
    return line.toString();
  }

  private static void sleepQuietly(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (!reached.getAsBoolean() && System.nanoTime() < deadline) {
      Thread.sleep(SAMPLE_MILLIS);
    }
  }
}
