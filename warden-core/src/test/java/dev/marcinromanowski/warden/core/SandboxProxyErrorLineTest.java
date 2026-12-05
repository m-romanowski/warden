package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SandboxProxyErrorLineTest {

  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final long WAIT_MILLIS = 5_000;
  private static final long POLL_MILLIS = 10;
  private static final int REPETITIONS = 200;
  private static final long SLOW_ANSWER_MILLIS = 200;
  private static final String CLIENT_LEFT = "failed-without-answer the client's connection ended";
  private static final Set<String> CLIENT_LEFT_TEXTS = Set.of(CLIENT_LEFT, "failed-after-head 200 the client's connection ended");

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void endsAnExchangeWhoseLookupThrewAnErrorWithOneLine(ProxyConnector connector, @TempDir Path directory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = connector.start(directory, EVERY_HOST, Optional.empty(), lines::add,
            throwingFor("error.example", new AssertionError("the lookup failed"), origin))) {
      String failed = connector.exchange(proxy, directory, forward("error.example"));
      awaitThat(() -> lined(lines, "HTTP GET http://error.example/"));

      assertThat(failed)
          .startsWith("HTTP/1.1 502 ");
      assertThat(terminal(lines, "HTTP GET http://error.example/"))
          .containsExactly("HTTP GET http://error.example/ refused=502 the exchange failed");
      assertThat(connector.exchange(proxy, directory, forward("allowed.example")))
          .startsWith("HTTP/1.1 200 ");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void endsaTunnelWhoseConnectThrewAnErrorWithOneLine(ProxyConnector connector, @TempDir Path directory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = connector.start(directory, EVERY_HOST, Optional.empty(), lines::add,
            ProxyAssembly.of(origin.resolver(), new Server())
                .withConnectSeam(SandboxProxyErrorLineTest::failingTheErrorTunnel))) {
      String failed = headOf(connector, proxy, directory, tunnel("error.example"));
      awaitThat(() -> lined(lines, "CONNECT error.example:443"));

      assertThat(failed)
          .startsWith("HTTP/1.1 5");
      assertThat(terminal(lines, "CONNECT error.example:443"))
          .hasSize(1);
      try (ProxyConversation next = connector.open(proxy, directory)) {
        next.send(tunnel("allowed.example"));
        assertThat(next.readHead())
            .startsWith("HTTP/1.1 200 ");
      }
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void leavesaTunnelWhoseConnectThrewNothingForTheCloseToEndAgain(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    String failed;
    try (CapOrigin origin = CapOrigin.answering()) {
      SandboxProxyServer proxy = connector.start(directory, EVERY_HOST, Optional.empty(), lines::add,
          ProxyAssembly.of(origin.resolver(), new Server())
              .withConnectSeam(SandboxProxyErrorLineTest::failingTheErrorTunnel));
      try (proxy) {
        failed = headOf(connector, proxy, directory, tunnel("error.example"));
        awaitThat(() -> lined(lines, "CONNECT error.example:443"));
      }
    }

    assertThat(failed)
        .startsWith("HTTP/1.1 5");
    assertThat(terminal(lines, "CONNECT error.example:443"))
        .hasSize(1)
        .noneMatch(line -> line.endsWith("the sandbox proxy closed"));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void endsaPendingExchangeWhoseConnectionClosedWithTheClientLeaveLine(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicInteger asked = new AtomicInteger();
    NetworkAskHandler never = request -> {
      asked.incrementAndGet();
      return new CompletableFuture<>();
    };
    Server server = new Server();
    try (SandboxProxyServer proxy = connector.start(directory, List.of(), Optional.of(never), lines::add,
        ProxyAssembly.of(NowhereResolver.resolver(), server));
        ProxyConversation client = connector.open(proxy, directory)) {
      client.send(forward("asked.example"));
      awaitThat(() -> asked.get() == 1);
      for (Connector each : server.getConnectors()) {
        AbstractConnector listening = (AbstractConnector) each;
        listening.getConnectedEndPoints()
            .forEach(EndPoint::close);
      }
      awaitThat(() -> lined(lines, "HTTP GET http://asked.example/"));

      assertThat(terminal(lines, "HTTP GET http://asked.example/"))
          .containsExactly("HTTP GET http://asked.example/ " + CLIENT_LEFT);
    }
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void letsaVirtualMachineErrorInaLookupReachItsThreadAfterOneLine(@TempDir Path directory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> uncaught.add(failure));
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = ProxyConnector.TCP.start(directory, EVERY_HOST, Optional.empty(), lines::add,
            throwingFor("overflow.example", new StackOverflowError("the lookup overflowed"), origin))) {
      try (Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())) {
        client.setSoTimeout((int) WAIT_MILLIS);
        String request = forward("overflow.example");
        client.getOutputStream()
            .write(request.getBytes(StandardCharsets.US_ASCII));
        statusLine(client.getInputStream());
      } catch (IOException ended) {
        Thread.onSpinWait();
      }
      awaitThat(() -> lined(lines, "HTTP GET http://overflow.example/") && !uncaught.isEmpty());

      assertThat(terminal(lines, "HTTP GET http://overflow.example/"))
          .hasSize(1);
      assertThat(uncaught)
          .hasAtLeastOneElementOfType(StackOverflowError.class);
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(previous);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void deniesaRequestWhoseAskHandlerThrewAnErrorAtOnceWithOneLine(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    NetworkAskHandler throwing = request -> {
      throw new AssertionError("the ask handler failed");
    };
    try (SandboxProxyServer proxy = connector.start(directory, List.of(), Optional.of(throwing), lines::add,
        NowhereResolver.resolver())) {
      String denied = connector.exchange(proxy, directory, forward("asked.example"));
      awaitThat(() -> lined(lines, "HTTP GET http://asked.example/"));

      assertThat(denied)
          .startsWith("HTTP/1.1 403 ");
      assertThat(terminal(lines, "HTTP GET http://asked.example/"))
          .containsExactly("HTTP GET http://asked.example/ decision=DENY");
    }
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void letsaVirtualMachineErrorInAnAskHandlerReachItsThreadAfterItsDenial(@TempDir Path directory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    NetworkAskHandler overflowing = request -> {
      throw new StackOverflowError("the ask handler overflowed");
    };
    Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> uncaught.add(failure));
    try (SandboxProxyServer proxy = ProxyConnector.TCP.start(directory, List.of(), Optional.of(overflowing), lines::add,
        NowhereResolver.resolver())) {
      String denied = ProxyConnector.TCP.exchange(proxy, directory, forward("asked.example"));
      awaitThat(() -> lined(lines, "HTTP GET http://asked.example/") && !uncaught.isEmpty());

      assertThat(denied)
          .startsWith("HTTP/1.1 403 ");
      assertThat(terminal(lines, "HTTP GET http://asked.example/"))
          .containsExactly("HTTP GET http://asked.example/ decision=DENY");
      assertThat(uncaught)
          .hasAtLeastOneElementOfType(StackOverflowError.class);
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(previous);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void keepsTheDocumentedLinesOfClientsThatLeaveOrResetAfterTheirHead(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    List<String> wrong = new ArrayList<>();
    int lined = 0;
    Server server = new Server();
    try (CapOrigin origin = CapOrigin.answeringAfter(SLOW_ANSWER_MILLIS);
        SandboxProxyServer proxy = connector.start(directory, EVERY_HOST, Optional.empty(), lines::add, origin.resolver(), server)) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      for (int each = 0; each < REPETITIONS; each++) {
        boolean finishing = each % 2 == 0;
        try (ProxyConversation client = accepted.next(() -> finishing ? connector.open(proxy, directory)
            : connector.openResettingOnClose(proxy, directory))) {
          client.send(forward("leaving" + each + ".example"));
        }
      }
      Thread.sleep(WAIT_MILLIS);
      for (int each = 0; each < REPETITIONS; each++) {
        String subject = "HTTP GET http://leaving" + each + ".example/";
        List<String> ended = terminal(lines, subject);
        lined += ended.isEmpty() ? 0 : 1;
        if (ended.size() > 1 || ended.stream()
            .anyMatch(line -> !CLIENT_LEFT_TEXTS.contains(line.substring(subject.length() + 1)))) {
          wrong.add(each + " " + ended);
        }
      }
    }

    assertThat(wrong)
        .isEmpty();
    assertThat(lined)
        .isPositive();
  }

  private static void failingTheErrorTunnel(String subject) {
    if (subject.startsWith("CONNECT error.example")) {
      throw new AssertionError("the connect failed");
    }
  }

  private static ProxyAssembly throwingFor(String failingHost, Error failure, CapOrigin origin) {
    SocketAddressResolver answering = origin.resolver();
    SocketAddressResolver resolver = (host, port, context, promise) -> {
      if (host.equals(failingHost)) {
        throw failure;
      }
      answering.resolve(host, port, context, promise);
    };
    return ProxyAssembly.of(resolver, new Server());
  }

  private static boolean lined(List<String> lines, String subject) {
    List<String> ended = terminal(lines, subject);
    return !ended.isEmpty();
  }

  private static List<String> terminal(List<String> lines, String subject) {
    return lines.stream()
        .filter(line -> line.startsWith(subject + " "))
        .filter(line -> !line.endsWith(" decision=ALLOW"))
        .toList();
  }

  private static String forward(String host) {
    return "GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
  }

  private static String tunnel(String host) {
    return "CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n";
  }

  private static String headOf(ProxyConnector connector, SandboxProxyServer proxy, Path directory, String request) throws IOException {
    try (ProxyConversation conversation = connector.open(proxy, directory)) {
      conversation.send(request);
      return conversation.readHead();
    }
  }

  private static String statusLine(InputStream input) throws IOException {
    StringBuilder line = new StringBuilder();
    int next;
    while ((next = input.read()) >= 0 && next != '\r') {
      line.append((char) next);
    }
    return line.toString();
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (!reached.getAsBoolean() && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
  }
}
