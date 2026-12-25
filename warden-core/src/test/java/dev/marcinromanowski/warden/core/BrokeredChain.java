package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.http.UriCompliance;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.handler.ErrorHandler;

final class BrokeredChain implements AutoCloseable {

  static final long ANSWER_SECONDS = 10;
  private static final long LINE_WAIT_NANOS = TimeUnit.SECONDS.toNanos(5);
  private static final int SOCKET_TIMEOUT_MILLIS = 10_000;

  private final Server server;
  private final AbstractConnector connector;
  private final NetworkDecisions decisions;
  private final AddressRuleResolver lookups;
  private final ExchangeLines lines;
  private final BrokeredChainParts parts;
  private final List<String> written;
  private final List<Object> errorExceptions;
  private final AtomicBoolean closed = new AtomicBoolean();

  private BrokeredChain(
      Server server,
      AbstractConnector connector,
      NetworkDecisions decisions,
      AddressRuleResolver lookups,
      ExchangeLines lines,
      BrokeredChainParts parts,
      List<String> written,
      List<Object> errorExceptions
  ) {
    this.server = server;
    this.connector = connector;
    this.decisions = decisions;
    this.lookups = lookups;
    this.lines = lines;
    this.parts = parts;
    this.written = written;
    this.errorExceptions = errorExceptions;
  }

  static BrokeredChain local(List<BrokeredUpstream> upstreams) throws Exception {
    return start(BrokeredChainSettings.of(upstreams));
  }

  static BrokeredChain start(BrokeredChainSettings settings) throws Exception {
    Server server = settings.server();
    List<String> written = new CopyOnWriteArrayList<>();
    NetworkDecisions decisions = new NetworkDecisions(settings.rules(), settings.ask(), "broker-test");
    ExchangeLines lines = new ExchangeLines(new UnattendedDiagnostics(written::add), decisions::closedAt);
    AddressRuleResolver lookups = new AddressRuleResolver(settings.resolver(), decisions.rules(), new UnattendedDiagnostics(written::add));
    ProxyOwnAddress ownAddress = new ProxyOwnAddress(lines, Optional.empty());
    SandboxForwardProxyHandler forward = new SandboxForwardProxyHandler(decisions, server.getThreadPool(), lines, lookups, ownAddress);
    forward.setUseServerThreadPool(true);
    SandboxConnectHandler connect = new SandboxConnectHandler(forward, decisions, lines, lookups, ownAddress, subject -> {
    });
    connect.setIdleTimeout(settings.idleMillis());
    BrokeredUpstreamHandler broker = new BrokeredUpstreamHandler(connect, lines, settings.upstreams(), settings.beforeDecision());
    SandboxErrorHandler errors = new SandboxErrorHandler(lines);
    List<Object> errorExceptions = new CopyOnWriteArrayList<>();
    server.setErrorHandler((Request.Handler) (request, response, callback) -> {
      Object seen = request.getAttribute(ErrorHandler.ERROR_EXCEPTION);
      if (seen != null) {
        errorExceptions.add(seen);
      }
      return errors.handle(request, response, callback);
    });
    CountedCallbacks counted = new CountedCallbacks(broker);
    server.setHandler(new SandboxAuthorityHandler(counted, lines, new PendingCallbacks(server.getThreadPool())));
    HttpConnectionFactory factory = SandboxProxyServer.connectionFactory();
    if (settings.unsafeUris()) {
      factory.getHttpConfiguration()
          .setUriCompliance(UriCompliance.UNSAFE);
    }
    AbstractConnector connector = settings.overSockets() ? new ServerConnector(server, 1, 1, factory) : new LocalConnector(server, factory);
    if (connector instanceof ServerConnector listening) {
      listening.setHost(InetAddress.getLoopbackAddress()
          .getHostAddress());
    }
    connector.setIdleTimeout(settings.idleMillis());
    server.addConnector(connector);
    server.start();
    BrokeredChainParts parts = new BrokeredChainParts(broker, counted);
    return new BrokeredChain(server, connector, decisions, lookups, lines, parts, written, errorExceptions);
  }

  HttpTester.Response send(String raw) throws Exception {
    LocalConnector local = (LocalConnector) connector;
    String answer = local.getResponse(raw, false, ANSWER_SECONDS, TimeUnit.SECONDS);
    return HttpTester.parseResponse(answer);
  }

  HttpTester.Response sendHead(String raw) throws Exception {
    LocalConnector local = (LocalConnector) connector;
    String answer = local.getResponse(raw, true, ANSWER_SECONDS, TimeUnit.SECONDS);
    return HttpTester.parseHeadResponse(answer);
  }

  List<Object> errorExceptions() {
    return List.copyOf(errorExceptions);
  }

  int port() {
    ServerConnector listening = (ServerConnector) connector;
    return listening.getLocalPort();
  }

  LocalConnector.LocalEndPoint open(String raw) {
    LocalConnector local = (LocalConnector) connector;
    return local.executeRequest(raw);
  }

  Socket socket() throws IOException {
    Socket socket = new Socket();
    socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port()));
    socket.setSoTimeout(SOCKET_TIMEOUT_MILLIS);
    return socket;
  }

  static void write(Socket socket, String raw) throws IOException {
    socket.getOutputStream()
        .write(raw.getBytes(StandardCharsets.ISO_8859_1));
    socket.getOutputStream()
        .flush();
  }

  List<String> lines() {
    return List.copyOf(written);
  }

  List<String> awaitLines(int count) throws InterruptedException {
    long deadline = System.nanoTime() + LINE_WAIT_NANOS;
    while (written.size() < count && System.nanoTime() - deadline < 0) {
      Thread.sleep(2);
    }
    return lines();
  }

  List<String> exchangeLines() {
    return written.stream()
        .filter(line -> line.startsWith("HTTP ") || line.startsWith("CONNECT "))
        .toList();
  }

  List<String> awaitExchangeLines(int count) throws InterruptedException {
    long deadline = System.nanoTime() + LINE_WAIT_NANOS;
    while (exchangeLines()
        .size() < count && System.nanoTime() - deadline < 0) {
      Thread.sleep(2);
    }
    return exchangeLines();
  }

  int liveCalls(String host) {
    return parts.broker()
        .liveCalls(host);
  }

  List<Thread> aliveThreads() {
    return parts.broker()
        .exchanges()
        .aliveThreads();
  }

  CountedCallbacks callbacks() {
    return parts.counted();
  }

  int unsettled() {
    return lines.unsettledCount();
  }

  @Override
  public void close() throws Exception {
    if (!closed.compareAndSet(false, true)) {
      return;
    }
    decisions.close();
    lookups.close();
    server.stop();
    lines.endEveryUnsettled();
  }
}
