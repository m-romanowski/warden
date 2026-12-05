package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SandboxProxyConnectionCapTest {

  private static final List<NetworkRule> RULES = List.of(
      NetworkRule.allowHost("allowed.example", "allowed"),
      new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied")
  );
  private static final String REFUSAL = "HTTP/1.1 503 Service Unavailable";
  private static final String TUNNEL = "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n";
  private static final String DENIED = "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n";
  private static final String THROUGH_THE_TUNNEL = "GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
  private static final String BAD_PORT = "GET http://bad.example:99999/ HTTP/1.1\r\nHost: bad.example:99999\r\n\r\n";
  private static final String ASKED = "GET http://asked.example/ HTTP/1.1\r\nHost: asked.example\r\n\r\n";
  private static final String ASKED_TUNNEL = "CONNECT asked.example:443 HTTP/1.1\r\nHost: asked.example:443\r\n\r\n";
  private static final int MARGIN = SessionBudget.REFUSING;
  private static final int CLOSING_AT_ACCEPT = 3;
  private static final long WAIT_MILLIS = 5_000;
  private static final long POLL_MILLIS = 10;
  private static final long TRICKLE_MILLIS = 100;
  private static final int TRICKLE_ROUNDS = 30;
  private static final int REFUSAL_TRIES = 100;
  private static final int CONNECT_ATTEMPTS = 100;
  private static final int HELD_CONNECT_MILLIS = 2_000;
  private static final long SLOW_LINE_MILLIS = 1_500;
  private static final int WRITE_CHUNK_BYTES = 64 * 1024;
  private static final long SLOW_FLUSH_MILLIS = 30_000;

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void refusesTheConnectionPastTheBoundAtOnceWhateverTheServedOnesHold(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = start(connector, directory, lines::add, assembly(origin.resolver(), 2));
        Held held = new Held()) {
      held.add(tunnel(connector, proxy, directory));
      held.add(tunnel(connector, proxy, directory));
      ProxyConversation past = held.add(connector.open(proxy, directory));
      past.send("GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n");

      assertThat(statusLine(past.input()))
          .isEqualTo(REFUSAL);
      awaitThat(() -> lines.contains("refused=connection-cap served=2 refusing=1"));
      assertThat(lines)
          .contains("refused=connection-cap served=2 refusing=1");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void answersTheConnectionPastTheBoundWithaWholeRefusalThatClosesIt(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(), assembly(origin.resolver(), 1));
        Held held = new Held()) {
      held.add(tunnel(connector, proxy, directory));
      ProxyConversation past = held.add(connector.open(proxy, directory));

      assertThat(past.readToEnd())
          .isEqualTo(REFUSAL + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void stopsReadingaRefusedConnectionAfterItsByteBound(ProxyConnector connector, @TempDir Path directory) throws Exception {
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(), assembly(origin.resolver(), 1));
        Held held = new Held()) {
      held.add(tunnel(connector, proxy, directory));
      ProxyConversation past = held.add(connector.open(proxy, directory));
      byte[] chunk = new byte[WRITE_CHUNK_BYTES];
      long written = 0;
      IOException failure = null;
      try {
        while (written < 4L * InputDrain.DRAIN_BYTES) {
          past.output()
              .write(chunk);
          written += chunk.length;
        }
      } catch (IOException ended) {
        failure = ended;
      }

      assertThat(failure)
          .isNotNull();
      assertThat(written)
          .isGreaterThan(InputDrain.DRAIN_BYTES - WRITE_CHUNK_BYTES)
          .isLessThan(4L * InputDrain.DRAIN_BYTES);
    }
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void boundsTheSessionOnItsOneListenerAndServesNoAddressItOnlyHolds(@TempDir Path directory) throws Exception {
    Server server = new Server();
    InetAddress primary = InetAddress.getLoopbackAddress();
    try (SandboxProxyServer proxy = start(ProxyConnector.TCP, directory, line -> Thread.onSpinWait(),
        ProxyAssembly.of(NowhereResolver.resolver(), server)
            .withProxyConnections(1));
        Held held = new Held()) {
      List<String> listeners = new ArrayList<>();
      for (Connector each : server.getConnectors()) {
        ServerConnector listening = (ServerConnector) each;
        listeners.add(listening.getHost());
      }
      held.add(socket(primary, proxy.port()));
      awaitThat(() -> proxy.budget()
          .servedCount() == 1);
      List<String> connectedWhereHeld = new ArrayList<>();
      for (InetAddress other : ProxyPortHold.otherLoopbackAddresses(primary)) {
        if (connectsWithin(other, proxy.port())) {
          connectedWhereHeld.add(other.getHostAddress());
        }
      }
      Socket past = held.add(socket(primary, proxy.port()));

      assertThat(listeners)
          .containsExactly(primary.getHostAddress());
      assertThat(connectedWhereHeld)
          .isEmpty();
      assertThat(statusLine(past.getInputStream()))
          .isEqualTo(REFUSAL);
      assertThat(proxy.budget()
          .servedCount())
          .isEqualTo(1);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void keepsaQuietServedTunnelAliveAtTheBound(ProxyConnector connector, @TempDir Path directory) throws Exception {
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(), assembly(origin.resolver(), 2)
            .withIdleTimeoutMillis(5_000));
        Held held = new Held()) {
      final ProxyConversation quiet = held.add(tunnel(connector, proxy, directory));
      ProxyConversation upload = held.add(connector.open(proxy, directory));
      upload.send("POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 100\r\n\r\n0123456789");
      awaitThat(() -> proxy.budget()
          .servedCount() == 2);
      ProxyConversation past = held.add(connector.open(proxy, directory));

      assertThat(statusLine(past.input()))
          .isEqualTo(REFUSAL);
      Thread.sleep(3_000);
      quiet.send(THROUGH_THE_TUNNEL);
      assertThat(statusLine(quiet.input()))
          .isEqualTo("HTTP/1.1 200 OK");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void freesTheSlotOfaClosedTunnelOnceAndKeepsItWhileTheTunnelLives(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(), assembly(origin.resolver(), 1));
        Held held = new Held()) {
      ProxyConversation closed = tunnel(connector, proxy, directory);
      closed.close();
      awaitThat(() -> proxy.budget()
          .servedCount() == 0);
      held.add(connector.open(proxy, directory));
      awaitThat(() -> proxy.budget()
          .servedCount() == 1);
      ProxyConversation past = held.add(connector.open(proxy, directory));

      assertThat(statusLine(past.input()))
          .isEqualTo(REFUSAL);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void servesTheNextConnectionOnceTheHeldOneClosedAfterManyRefusals(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    try (SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(),
        assembly(NowhereResolver.resolver(), 1))) {
      ProxyConversation first = connector.open(proxy, directory);
      awaitThat(() -> proxy.budget()
          .servedCount() == 1);
      List<String> refused = new ArrayList<>();
      for (int each = 0; each < REFUSAL_TRIES; each++) {
        try (ProxyConversation past = connector.open(proxy, directory)) {
          refused.add(statusLine(past.input()));
        }
      }
      first.close();
      awaitThat(() -> proxy.budget()
          .servedCount() == 0);

      assertThat(refused)
          .containsOnly(REFUSAL)
          .hasSize(REFUSAL_TRIES);
      assertThat(connector.exchange(proxy, directory, DENIED))
          .startsWith("HTTP/1.1 403 ");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void freesTheSlotsOfConnectionsTheProxyEndedAfteraBadHead(ProxyConnector connector, @TempDir Path directory) throws Exception {
    try (SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(),
        assembly(NowhereResolver.resolver(), 2));
        Held held = new Held()) {
      for (int each = 0; each < 2; each++) {
        assertThat(connector.exchange(proxy, directory, BAD_PORT))
            .startsWith("HTTP/1.1 400 ");
      }
      awaitThat(() -> proxy.budget()
          .servedCount() == 0);
      held.add(connector.open(proxy, directory));
      held.add(connector.open(proxy, directory));
      awaitThat(() -> proxy.budget()
          .servedCount() == 2);
      ProxyConversation past = held.add(connector.open(proxy, directory));

      assertThat(proxy.budget()
          .servedCount())
          .isEqualTo(2);
      assertThat(statusLine(past.input()))
          .isEqualTo(REFUSAL);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void keepsItsSetsEqualToTheOpenChannels(ProxyConnector connector, @TempDir Path directory) throws Exception {
    Server server = new Server();
    try (SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(),
        ProxyAssembly.of(NowhereResolver.resolver(), server)
            .withProxyConnections(2))) {
      try (Held held = new Held()) {
        for (int each = 0; each < 5; each++) {
          held.add(connector.open(proxy, directory));
        }
        awaitThat(() -> proxy.budget()
            .servedCount() == 2 && proxy.budget()
            .refusingCount() == 3 && connectedEndPoints(server) == 5);

        assertThat(List.of(proxy.budget()
            .servedCount(), proxy.budget()
            .refusingCount(), connectedEndPoints(server)))
            .containsExactly(2, 3, 5);
      }
      awaitThat(() -> connectedEndPoints(server) == 0 && proxy.budget()
          .servedCount() == 0 && proxy.budget()
          .refusingCount() == 0);

      assertThat(List.of(proxy.budget()
          .servedCount(), proxy.budget()
          .refusingCount(), connectedEndPoints(server)))
          .containsExactly(0, 0, 0);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void countsaQueuedUploadAgainstTheBound(ProxyConnector connector, @TempDir Path directory) throws Exception {
    int bound = 65;
    Server server = new Server();
    try (CapOrigin origin = CapOrigin.silent();
        SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(), assembly(origin.resolver(), server, bound));
        Held held = new Held()) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      for (int each = 0; each < bound; each++) {
        held.add(accepted.next(() -> connector.open(proxy, directory)))
            .send("POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 2\r\n\r\nok");
      }
      awaitThat(() -> origin.open() == 64 && proxy.budget()
          .servedCount() == bound);
      ProxyConversation past = held.add(accepted.next(() -> connector.open(proxy, directory)));

      assertThat(origin.open())
          .isEqualTo(64);
      assertThat(statusLine(past.input()))
          .isEqualTo(REFUSAL);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void asksNothingForaConnectionPastTheBound(ProxyConnector connector, @TempDir Path directory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    AtomicInteger asked = new AtomicInteger();
    NetworkAskHandler blocking = request -> {
      asked.incrementAndGet();
      return new CompletableFuture<>();
    };
    try (SandboxProxyServer proxy = connector.start(directory, RULES, Optional.of(blocking), lines::add,
        assembly(NowhereResolver.resolver(), 1));
        Held held = new Held()) {
      held.add(connector.open(proxy, directory))
          .send(ASKED);
      awaitThat(() -> asked.get() == 1);
      ProxyConversation past = held.add(connector.open(proxy, directory));
      past.send(ASKED_TUNNEL);

      assertThat(statusLine(past.input()))
          .isEqualTo(REFUSAL);
      assertThat(asked.get())
          .isEqualTo(1);
      assertThat(lines)
          .noneMatch(line -> line.contains("decision="));
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void writesOneCapLineForEachRefusalAndNoExchangeLine(ProxyConnector connector, @TempDir Path directory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    try (SandboxProxyServer proxy = start(connector, directory, lines::add, assembly(NowhereResolver.resolver(), 1));
        Held held = new Held()) {
      held.add(connector.open(proxy, directory));
      awaitThat(() -> proxy.budget()
          .servedCount() == 1);
      for (int each = 0; each < 3; each++) {
        ProxyConversation past = held.add(connector.open(proxy, directory));
        past.send(DENIED);
        statusLine(past.input());
      }
      ProxyConversation silent = held.add(connector.open(proxy, directory));
      InputStream silentInput = silent.input();
      statusLine(silentInput);
      awaitThat(() -> capLines(lines)
          .size() == 4);

      assertThat(capLines(lines))
          .hasSize(4);
      assertThat(lines)
          .allMatch(line -> line.startsWith("proxy started ") || line.startsWith("refused=connection-cap "));
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void spendsAtMostTheMarginOnRefusals(ProxyConnector connector, @TempDir Path directory) throws Exception {
    Server server = new Server();
    UnixOperatingSystemMXBean process = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    try (SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(),
        ProxyAssembly.of(NowhereResolver.resolver(), server)
            .withProxyConnections(1));
        Held held = new Held()) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      long base = process.getOpenFileDescriptorCount();
      List<SocketChannel> clients = new ArrayList<>();
      for (int each = 0; each < 1 + MARGIN + 50; each++) {
        clients.add(held.add(accepted.next(() -> rawChannel(connector, proxy, directory))));
      }
      long mostDescriptors = 0;
      int mostEndPoints = 0;
      for (int round = 0; round < TRICKLE_ROUNDS; round++) {
        for (SocketChannel client : clients) {
          trickle(client);
        }
        mostDescriptors = Math.max(mostDescriptors, process.getOpenFileDescriptorCount());
        mostEndPoints = Math.max(mostEndPoints, connectedEndPoints(server));
        Thread.sleep(TRICKLE_MILLIS);
      }

      assertThat(mostDescriptors)
          .isLessThanOrEqualTo(base + clients.size() + 1 + MARGIN + CLOSING_AT_ACCEPT);
      assertThat(mostEndPoints)
          .isLessThanOrEqualTo(1 + MARGIN + CLOSING_AT_ACCEPT);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void deliversTheRefusalToaClientThatSentItsHead(ProxyConnector connector, @TempDir Path directory) throws Exception {
    try (SandboxProxyServer proxy = start(connector, directory, line -> Thread.onSpinWait(),
        assembly(NowhereResolver.resolver(), 1));
        Held held = new Held()) {
      held.add(connector.open(proxy, directory));
      awaitThat(() -> proxy.budget()
          .servedCount() == 1);
      List<String> answers = new ArrayList<>();
      for (int each = 0; each < REFUSAL_TRIES; each++) {
        try (ProxyConversation past = connector.open(proxy, directory)) {
          past.send(DENIED);
          answers.add(statusLine(past.input()));
        } catch (IOException reset) {
          answers.add(reset.getClass()
              .getSimpleName());
        }
      }

      assertThat(answers)
          .containsOnly(REFUSAL);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void boundsEachSessionOnItsOwn(ProxyConnector connector, @TempDir Path directory) throws Exception {
    Path first = Files.createDirectory(directory.resolve("a"));
    Path second = Files.createDirectory(directory.resolve("b"));
    try (SandboxProxyServer full = start(connector, first, line -> Thread.onSpinWait(), assembly(NowhereResolver.resolver(), 1));
        SandboxProxyServer other = start(connector, second, line -> Thread.onSpinWait(),
            assembly(NowhereResolver.resolver(), 1));
        Held held = new Held()) {
      held.add(connector.open(full, first));
      awaitThat(() -> full.budget()
          .servedCount() == 1);

      assertThat(statusLine(held.add(connector.open(full, first))
          .input()))
          .isEqualTo(REFUSAL);
      assertThat(connector.exchange(other, second, DENIED))
          .startsWith("HTTP/1.1 403 ");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void flushesTheClosedAtAcceptCountOnaPoolThread(ProxyConnector connector, @TempDir Path directory) throws Exception {
    List<String> threads = new CopyOnWriteArrayList<>();
    List<String> lines = new CopyOnWriteArrayList<>();
    Consumer<String> recording = line -> {
      threads.add(Thread.currentThread()
          .getName());
      lines.add(line);
    };
    Server server = new Server();
    try (SandboxProxyServer proxy = start(connector, directory, recording, assembly(NowhereResolver.resolver(), server, 1));
        Held held = new Held()) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      fillTheMargin(connector, proxy, directory, held, accepted);
      long overflowed = System.nanoTime();
      closeOneAtAccept(connector, proxy, directory, held, accepted);
      awaitThat(() -> flushed(lines));
      long flushedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - overflowed);
      String flushing = threads.get(lines.indexOf(firstFlushLine(lines)));

      assertThat(flushedMillis)
          .isLessThanOrEqualTo(1_000);
      assertThat(flushing)
          .doesNotContain("acceptor")
          .doesNotStartWith("Scheduler");
    }
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void writesTheClosedAtAcceptCountOnceaSlowLineConsumerLeavesThePool(@TempDir Path directory) throws Exception {
    List<String> threads = new CopyOnWriteArrayList<>();
    List<String> lines = new CopyOnWriteArrayList<>();
    Consumer<String> slowOnRefusals = line -> {
      if (line.startsWith("refused=connection-cap")) {
        sleepQuietly(SLOW_LINE_MILLIS);
      }
      threads.add(Thread.currentThread()
          .getName());
      lines.add(line);
    };
    Server server = SandboxProxyServer.newServer();
    try (SandboxProxyServer proxy = start(ProxyConnector.TCP, directory, slowOnRefusals, assembly(NowhereResolver.resolver(), server, 1));
        Held held = new Held()) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      held.add(accepted.next(() -> ProxyConnector.TCP.open(proxy, directory)));
      awaitThat(() -> proxy.budget()
          .servedCount() == 1);
      closeOneAtAccept(ProxyConnector.TCP, proxy, directory, held, accepted);
      long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(SLOW_FLUSH_MILLIS);
      while (!flushed(lines) && System.nanoTime() < deadline) {
        Thread.sleep(POLL_MILLIS);
      }

      assertThat(flushed(lines))
          .isTrue();
      assertThat(threads.get(lines.indexOf(firstFlushLine(lines))))
          .doesNotContain("acceptor")
          .doesNotStartWith("Scheduler");
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void writesNoLineFromAnAcceptorThread(ProxyConnector connector, @TempDir Path directory) throws Exception {
    List<String> threads = new CopyOnWriteArrayList<>();
    List<String> lines = new CopyOnWriteArrayList<>();
    Consumer<String> recording = line -> {
      threads.add(Thread.currentThread()
          .getName());
      lines.add(line);
    };
    Server server = new Server();
    try (SandboxProxyServer proxy = start(connector, directory, recording, assembly(NowhereResolver.resolver(), server, 1));
        Held held = new Held()) {
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      fillTheMargin(connector, proxy, directory, held, accepted);
      closeOneAtAccept(connector, proxy, directory, held, accepted);
      awaitThat(() -> flushed(lines));

      assertThat(capLines(lines))
          .isNotEmpty();
      assertThat(flushLine(lines))
          .isPresent();
      assertThat(threads)
          .noneMatch(name -> name.contains("acceptor"));
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void flushesTheClosedAtAcceptCountWhenTheProxyCloses(ProxyConnector connector, @TempDir Path directory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    try (Held held = new Held()) {
      Server server = new Server();
      SandboxProxyServer proxy = start(connector, directory, lines::add, assembly(NowhereResolver.resolver(), server, 1));
      AcceptedConnections accepted = AcceptedConnections.countedOn(server);
      fillTheMargin(connector, proxy, directory, held, accepted);
      closeOneAtAccept(connector, proxy, directory, held, accepted);
      proxy.close();
    }

    assertThat(flushLine(lines))
        .isPresent();
    assertThat(lines.indexOf(firstFlushLine(lines)))
        .isLessThan(lines.size() - 1);
    assertThat(lines.getLast())
        .startsWith("proxy stopped ");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void keepsTheSlotOfaClientThatLeftDuringaPendingAsk(ProxyConnector connector, @TempDir Path directory) throws Exception {
    AtomicInteger asked = new AtomicInteger();
    NetworkAskHandler blocking = request -> {
      asked.incrementAndGet();
      return new CompletableFuture<>();
    };
    try (SandboxProxyServer proxy = connector.start(directory, RULES, Optional.of(blocking), line -> Thread.onSpinWait(),
        assembly(NowhereResolver.resolver(), 2));
        Held held = new Held()) {
      for (int each = 0; each < 2; each++) {
        try (ProxyConversation leaving = connector.open(proxy, directory)) {
          leaving.send(ASKED);
          int expected = each + 1;
          awaitThat(() -> asked.get() == expected);
        }
      }
      Thread.sleep(500);
      ProxyConversation past = held.add(connector.open(proxy, directory));

      assertThat(statusLine(past.input()))
          .isEqualTo(REFUSAL);
      assertThat(asked.get())
          .isEqualTo(2);
    }
  }

  private static void fillTheMargin(
      ProxyConnector connector,
      SandboxProxyServer proxy,
      Path directory,
      Held held,
      AcceptedConnections accepted
  ) throws Exception {
    held.add(accepted.next(() -> connector.open(proxy, directory)));
    awaitThat(() -> proxy.budget()
        .servedCount() == 1);
    for (int each = 0; each < MARGIN; each++) {
      held.add(accepted.next(() -> connector.open(proxy, directory)));
    }
    awaitThat(() -> proxy.budget()
        .refusingCount() == MARGIN);
  }

  private static void closeOneAtAccept(
      ProxyConnector connector,
      SandboxProxyServer proxy,
      Path directory,
      Held held,
      AcceptedConnections accepted
  ) throws IOException, InterruptedException {
    for (int attempt = 0; attempt < CONNECT_ATTEMPTS; attempt++) {
      while (proxy.budget()
          .refusingCount() < MARGIN) {
        held.add(accepted.next(() -> connector.open(proxy, directory)));
      }
      ProxyConversation past = held.add(accepted.next(() -> connector.open(proxy, directory)));
      if (endedUnanswered(past.input())) {
        return;
      }
    }
    throw new IllegalStateException("no connection was closed at accept in " + CONNECT_ATTEMPTS + " tries");
  }

  private static boolean endedUnanswered(InputStream input) {
    try {
      return input.read() < 0;
    } catch (IOException reset) {
      return true;
    }
  }

  private static void sleepQuietly(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static boolean flushed(List<String> lines) {
    Optional<String> flush = flushLine(lines);
    return flush.isPresent();
  }

  private static String firstFlushLine(List<String> lines) {
    Optional<String> flush = flushLine(lines);
    return flush.orElseThrow();
  }

  private static Optional<String> flushLine(List<String> lines) {
    return lines.stream()
        .filter(line -> line.startsWith("closed-at-accept="))
        .findFirst();
  }

  private static ProxyAssembly assembly(SocketAddressResolver resolver, int bound) {
    return assembly(resolver, new Server(), bound);
  }

  private static ProxyAssembly assembly(SocketAddressResolver resolver, Server server, int bound) {
    return ProxyAssembly.of(resolver, server)
        .withProxyConnections(bound);
  }

  private static SandboxProxyServer start(ProxyConnector connector, Path directory, Consumer<String> lines, ProxyAssembly assembly) {
    return connector.start(directory, RULES, Optional.empty(), lines, assembly);
  }

  private static ProxyConversation tunnel(ProxyConnector connector, SandboxProxyServer proxy, Path directory) throws IOException {
    ProxyConversation tunnel = connector.open(proxy, directory);
    tunnel.send(TUNNEL);
    String head = tunnel.readHead();
    if (!head.startsWith("HTTP/1.1 200 ")) {
      tunnel.close();
      throw new IllegalStateException("the tunnel was not opened: " + head);
    }
    return tunnel;
  }

  private static boolean connectsWithin(InetAddress address, int port) throws IOException {
    try (Socket client = new Socket()) {
      client.connect(new InetSocketAddress(address, port), HELD_CONNECT_MILLIS);
      return true;
    } catch (ConnectException | SocketTimeoutException notConnected) {
      return false;
    }
  }

  private static Socket socket(InetAddress address, int port) throws IOException {
    Socket socket = new Socket(address, port);
    socket.setSoTimeout((int) WAIT_MILLIS);
    return socket;
  }

  private static SocketChannel rawChannel(ProxyConnector connector, SandboxProxyServer proxy, Path directory) throws IOException {
    if (connector == ProxyConnector.TCP) {
      return SocketChannel.open(new InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.port()));
    }
    return SocketChannel.open(UnixDomainSocketAddress.of(directory.resolve(ProxyConnector.PROXY_SOCKET)));
  }

  private static void trickle(SocketChannel client) {
    try {
      client.write(ByteBuffer.wrap(new byte[] {'G'}));
    } catch (IOException ended) {
      Thread.onSpinWait();
    }
  }

  private static int connectedEndPoints(Server server) {
    int open = 0;
    for (Connector each : server.getConnectors()) {
      AbstractConnector connector = (AbstractConnector) each;
      open += connector.getConnectedEndPoints()
          .size();
    }
    return open;
  }

  private static List<String> capLines(List<String> lines) {
    return lines.stream()
        .filter(line -> line.startsWith("refused=connection-cap "))
        .toList();
  }

  private static String statusLine(InputStream input) throws IOException {
    StringBuilder line = new StringBuilder();
    int next;
    while ((next = input.read()) >= 0 && next != '\r' && next != '\n') {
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
