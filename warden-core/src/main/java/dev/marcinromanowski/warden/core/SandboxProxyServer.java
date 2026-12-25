package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLimits;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.channels.Channel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.unixdomain.server.UnixDomainServerConnector;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler;

final class SandboxProxyServer implements AutoCloseable {

  static final long IDLE_TIMEOUT_MILLIS = 300_000L;
  static final int ACCEPTORS = 1;
  static final int SELECTORS = 2;
  static final int RESERVED_THREADS = 4;
  static final int CLIENT_SELECTORS = 1;
  private static final Duration STOP_MARGIN = Duration.ofSeconds(1);

  private final Server server;
  private final ProxyListener listener;
  private final ExchangeLines lines;
  private final Consumer<String> diagnostics;
  private final NetworkDecisions decisions;
  private final AddressRuleResolver lookups;
  private final SessionBudget budget;
  private final List<AutoCloseable> closedAfter = new CopyOnWriteArrayList<>();
  private volatile ProxyPortHold portHold;
  private volatile boolean stopped;

  private SandboxProxyServer(
      Server server,
      ProxyListener listener,
      ExchangeLines lines,
      Consumer<String> diagnostics,
      NetworkDecisions decisions,
      AddressRuleResolver lookups,
      SessionBudget budget
  ) {
    this.server = server;
    this.listener = listener;
    this.lines = lines;
    this.diagnostics = diagnostics;
    this.decisions = decisions;
    this.lookups = lookups;
    this.budget = budget;
  }

  static SandboxProxyServer startOnLoopback(
      InetAddress loopback,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics
  ) {
    return startOnLoopback(
        loopback, networkRules, askHandler, attributionHint, diagnostics, new SandboxSocketAddressResolver()
    );
  }

  static SandboxProxyServer startOnLoopback(
      InetAddress loopback,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      ReportingResolver upstreamResolver
  ) {
    return startOnLoopback(loopback, networkRules, askHandler, attributionHint, diagnostics, upstreamResolver, newServer());
  }

  static SandboxProxyServer startOnLoopback(
      InetAddress loopback,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      ReportingResolver upstreamResolver,
      Server server
  ) {
    return startOnLoopback(
        loopback, networkRules, askHandler, attributionHint, diagnostics,
        ProxyAssembly.of(upstreamResolver, server)
    );
  }

  static SandboxProxyServer startOnLoopback(
      InetAddress loopback,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      ProxyAssembly assembly
  ) {
    return startOnLoopback(loopback, networkRules, askHandler, attributionHint, ProxySinks.over(diagnostics), assembly);
  }

  static SandboxProxyServer startOnLoopback(
      InetAddress loopback,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      ProxySinks sinks,
      ProxyAssembly assembly
  ) {
    Preconditions.nonNull(loopback, "loopback");
    Preconditions.nonNull(sinks, "sinks");
    final Consumer<String> diagnostics = sinks.event();
    assembly.preload()
        .preload();
    ReportingResolver upstreamResolver = assembly.upstreamResolver();
    if (upstreamResolver instanceof SandboxSocketAddressResolver production) {
      production.requireWorkingBeforeTheProxyStarts();
    }
    Server server = assembly.server();
    NetworkDecisions decisions = new NetworkDecisions(networkRules, askHandler, attributionHint);
    AddressRuleResolver lookups = new AddressRuleResolver(upstreamResolver, decisions.rules(), sinks.payload());
    ExchangeLines lines = new ExchangeLines(sinks.payload(), decisions::closedAt);
    SessionBudget budget = sessionBudget(assembly, lines);
    ProxyPortHold held;
    try {
      held = ProxyPortHold.open(server, loopback, connectionFactory(budget), assembly.idleTimeoutMillis(), assembly.offLoopback(),
          assembly.wildcards(), new ProxyPortChoice(assembly.portForAttempt(), assembly.avoidedPorts()));
    } catch (RuntimeException failure) {
      decisions.close();
      lookups.close();
      throw failure;
    }
    PendingCallbacks pending = new PendingCallbacks(server.getThreadPool());
    held.listening()
        .forEach(listening -> {
          listening.addBean(budget);
          listening.addBean(pending);
          server.addConnector(listening);
        });
    ServerConnector connector = held.listening()
        .getFirst();
    try {
      startServing(server, decisions, lines, lookups, Optional.empty(), assembly, pending);
    } catch (RuntimeException failure) {
      held.listening()
          .forEach(ServerConnector::close);
      held.close();
      decisions.close();
      lookups.close();
      throw failure;
    }
    SandboxProxyServer proxy = new SandboxProxyServer(
        server, ProxyListener.tcp(connector.getLocalPort(), held.held()), lines, diagnostics, decisions, lookups, budget
    );
    proxy.holdsPortsThrough(held);
    return started(proxy);
  }

  static SandboxProxyServer startOnUnixSocket(
      Path socketPath,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics
  ) {
    return startOnUnixSocket(
        socketPath, networkRules, askHandler, attributionHint, diagnostics, new SandboxSocketAddressResolver()
    );
  }

  static SandboxProxyServer startOnUnixSocket(
      Path socketPath,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      ReportingResolver upstreamResolver
  ) {
    return startOnUnixSocket(socketPath, networkRules, askHandler, attributionHint, diagnostics, upstreamResolver, newServer());
  }

  static SandboxProxyServer startOnUnixSocket(
      Path socketPath,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      ReportingResolver upstreamResolver,
      Server server
  ) {
    return startOnUnixSocket(
        socketPath, networkRules, askHandler, attributionHint, diagnostics,
        ProxyAssembly.of(upstreamResolver, server)
    );
  }

  static SandboxProxyServer startOnUnixSocket(
      Path socketPath,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      ProxyAssembly assembly
  ) {
    Preconditions.nonNull(socketPath, "socketPath");
    Preconditions.nonNull(diagnostics, "diagnostics");
    assembly.preload()
        .preload();
    ReportingResolver upstreamResolver = assembly.upstreamResolver();
    if (upstreamResolver instanceof SandboxSocketAddressResolver production) {
      production.requireWorkingBeforeTheProxyStarts();
    }
    Server server = assembly.server();
    NetworkDecisions decisions = new NetworkDecisions(networkRules, askHandler, attributionHint);
    AddressRuleResolver lookups = new AddressRuleResolver(upstreamResolver, decisions.rules(), new UnattendedDiagnostics(diagnostics));
    ExchangeLines lines = new ExchangeLines(new UnattendedDiagnostics(diagnostics), decisions::closedAt);
    SessionBudget budget = sessionBudget(assembly, lines);
    UnixDomainServerConnector connector = new UnixDomainServerConnector(server, ACCEPTORS, SELECTORS, connectionFactory(budget));
    connector.setUnixDomainPath(socketPath);
    connector.setIdleTimeout(assembly.idleTimeoutMillis());
    connector.addBean(budget);
    PendingCallbacks pending = new PendingCallbacks(server.getThreadPool());
    connector.addBean(pending);
    server.addConnector(connector);
    try {
      startServing(
          server, decisions, lines, lookups, Optional.of(BwrapNetworkBridgeScript.egressAddress()), assembly, pending
      );
    } catch (RuntimeException failure) {
      decisions.close();
      lookups.close();
      throw failure;
    }
    return started(
        new SandboxProxyServer(
            server, ProxyListener.unixDomainSocket(DiagnosticsTarget.escaped(socketPath.toString())), lines, diagnostics,
            decisions, lookups, budget
        )
    );
  }

  private static SessionBudget sessionBudget(ProxyAssembly assembly, ExchangeLines lines) {
    SessionBudget budget = new SessionBudget(assembly.proxyConnections(), assembly.afterCheck());
    Server server = assembly.server();
    budget.writesTo(lines::write, server.getThreadPool(), server.getScheduler());
    return budget;
  }

  private static void startServing(
      Server server,
      NetworkDecisions decisions,
      ExchangeLines lines,
      AddressRuleResolver lookups,
      Optional<InetSocketAddress> reachedAt,
      ProxyAssembly assembly,
      PendingCallbacks pending
  ) {
    server.setErrorHandler(new SandboxErrorHandler(lines));
    server.setHandler(handlers(server, decisions, lines, lookups, reachedAt, assembly, pending));
    startServer(server);
  }

  private static SandboxProxyServer started(SandboxProxyServer proxyServer) {
    try {
      proxyServer.diagnostics.accept(DiagnosticsTarget.unseenEscaped("proxy started " + proxyServer.listener.name()));
    } catch (Throwable failure) {
      try {
        proxyServer.close();
      } catch (Throwable closing) {
        if (closing != failure) {
          failure.addSuppressed(closing);
        }
      }
      throw failure;
    }
    return proxyServer;
  }

  static Handler handlers(
      Server server,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics
  ) {
    return handlers(server, networkRules, askHandler, attributionHint, diagnostics, new SandboxSocketAddressResolver());
  }

  static Handler handlers(
      Server server,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      ReportingResolver upstreamResolver
  ) {
    NetworkDecisions decisions = new NetworkDecisions(networkRules, askHandler, attributionHint);
    return handlers(
        server, decisions, new ExchangeLines(new UnattendedDiagnostics(diagnostics), decisions::closedAt),
        new AddressRuleResolver(upstreamResolver, decisions.rules(), new UnattendedDiagnostics(diagnostics)), Optional.empty(),
        ProxyAssembly.of(upstreamResolver, server),
        new PendingCallbacks(server.getThreadPool())
    );
  }

  static Handler handlers(
      Server server,
      NetworkDecisions decisions,
      ExchangeLines lines,
      AddressRuleResolver checkedResolver,
      Optional<InetSocketAddress> reachedAt,
      ProxyAssembly assembly,
      PendingCallbacks pending
  ) {
    ProxyOwnAddress ownAddress = new ProxyOwnAddress(lines, reachedAt);
    SandboxForwardProxyHandler forwardHandler = new SandboxForwardProxyHandler(
        decisions, server.getThreadPool(), lines, checkedResolver, ownAddress
    );
    forwardHandler.setUseServerThreadPool(true);
    SandboxConnectHandler connectHandler = new SandboxConnectHandler(
        forwardHandler, decisions, lines, checkedResolver, ownAddress, assembly.connectSeam()
    );
    connectHandler.setIdleTimeout(assembly.idleTimeoutMillis());
    BrokeredUpstreamHandler brokeredHandler = new BrokeredUpstreamHandler(
        connectHandler, lines, assembly.brokeredUpstreams(), assembly.brokeredSeam()
    );
    return new SandboxAuthorityHandler(brokeredHandler, lines, pending);
  }

  static ProxyAssembly assembly(SandboxLimits limits, Supplier<List<InetAddress>> offLoopback) {
    return assembly(limits, offLoopback, WildcardHolds.forThisPlatform(), new SandboxSocketAddressResolver());
  }

  static ProxyAssembly assembly(
      SandboxLimits limits,
      Supplier<List<InetAddress>> offLoopback,
      WildcardHolds wildcards,
      ReportingResolver upstreamResolver
  ) {
    return ProxyAssembly.of(upstreamResolver, newServer(limits.proxyThreads()))
        .withProxyConnections(limits.proxyConnections())
        .withOffLoopback(offLoopback)
        .withWildcards(wildcards);
  }

  static Server newServer() {
    return newServer(SandboxLimits.DEFAULT_PROXY_THREADS);
  }

  static Server newServer(int threads) {
    QueuedThreadPool pool = new QueuedThreadPool(threads);
    pool.setReservedThreads(RESERVED_THREADS);
    pool.setDaemon(true);
    return new Server(pool, new ScheduledExecutorScheduler("warden-proxy-scheduler", true), null);
  }

  static HttpConnectionFactory connectionFactory() {
    return connectionFactory(new SessionBudget(Integer.MAX_VALUE));
  }

  static HttpConnectionFactory connectionFactory(SessionBudget budget) {
    HttpConfiguration configuration = new HttpConfiguration();
    configuration.setSendServerVersion(false);
    configuration.setSendDateHeader(false);
    configuration.setHttpCompliance(
        HttpCompliance.RFC9110.with("RFC9110_WARDEN_AUTHORITY", HttpCompliance.Violation.MISMATCHED_AUTHORITY)
    );
    return new Utf8HostConnectionFactory(configuration, budget);
  }

  void closesAlso(AutoCloseable resource) {
    closedAfter.add(Preconditions.nonNull(resource, "resource"));
  }

  private void holdsPortsThrough(ProxyPortHold held) {
    portHold = held;
    closesAlso(held);
  }

  SessionHolds adoptHolds() {
    if (portHold == null) {
      throw new IllegalStateException("This sandbox proxy holds no port for a session to adopt");
    }
    return portHold.adopt();
  }

  SessionBudget budget() {
    return budget;
  }

  int heldAddresses() {
    return listener.held();
  }

  int port() {
    return listener.port()
        .orElseThrow(() -> new IllegalStateException("This sandbox proxy listens on no TCP port"));
  }

  @Override
  public void close() {
    LaunchCleanup.runEach(
        this::stopServing,
        this::closeHolds,
        this::reportTheStop
    );
  }

  private void reportTheStop() {
    if (stopped) {
      diagnostics.accept(DiagnosticsTarget.unseenEscaped("proxy stopped " + listener.name()));
    }
  }

  void stopServing() {
    LaunchCleanup.runEach(
        decisions::close,
        lookups::close,
        () -> {
          stopServer(server);
          stopped = true;
        },
        budget::flush,
        lines::endEveryUnsettled
    );
  }

  void closeHolds() {
    if (stopped) {
      closedAfter.forEach(SandboxProxyServer::closeHeld);
    }
  }

  private static void closeHeld(AutoCloseable resource) {
    try {
      resource.close();
    } catch (Exception unclosable) {
      throw new IllegalStateException("Failed to release what the sandbox proxy held beside its port", unclosable);
    }
  }

  static void startServer(Server server) {
    requireAnAcceptorThreadEach(server);
    boolean interrupted = Thread.interrupted();
    try {
      server.start();
    } catch (Exception e) {
      SandboxEstablishmentException startFailure = new SandboxEstablishmentException("Failed to start sandbox proxy server", e);
      LaunchCleanup.releaseOnto(startFailure, () -> stopServer(server));
      throw startFailure;
    } catch (Error startFailure) {
      LaunchCleanup.releaseOnto(startFailure, () -> stopServer(server));
      throw startFailure;
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private static void requireAnAcceptorThreadEach(Server server) {
    for (Connector connector : server.getConnectors()) {
      if (!(connector instanceof AbstractConnector accepting) || accepting.getAcceptors() < ACCEPTORS) {
        throw new IllegalStateException("Sandbox proxy connector " + connector + " has no acceptor thread of its own, so"
            + " closing its listener could leave it accepting until Jetty's selector got to it");
      }
    }
  }

  static void stopServer(Server server) {
    LaunchCleanup.runEach(() -> stopListening(server), () -> stopWithinItsBound(server));
  }

  static Duration stopBound(Server server) {
    long jettyStopTimeout = Math.max(server.getStopTimeout(), server.getThreadPool() instanceof QueuedThreadPool pool
        ? pool.getStopTimeout() : 0);
    return Duration.ofMillis(jettyStopTimeout)
        .plus(STOP_MARGIN);
  }

  private static void stopWithinItsBound(Server server) {
    Duration bound = stopBound(server);
    AtomicReference<Throwable> failure = new AtomicReference<>();
    Thread stopping = Thread.ofPlatform()
        .daemon()
        .name("warden-proxy-stop")
        .start(() -> {
          try {
            server.stop();
          } catch (Throwable stopFailure) {
            failure.set(stopFailure);
          }
        });
    if (!joinThroughInterrupts(stopping, bound)) {
      throw new IllegalStateException("Failed to stop sandbox proxy server within " + bound);
    }
    Throwable stopFailure = failure.get();
    if (stopFailure instanceof Error error) {
      throw error;
    }
    if (stopFailure != null) {
      throw new IllegalStateException("Failed to stop sandbox proxy server", stopFailure);
    }
  }

  private static void stopListening(Server server) {
    LaunchCleanup.runEach(Stream.of(server.getConnectors())
        .map(connector -> (Runnable) () -> stopListening(connector))
        .toArray(Runnable[]::new));
  }

  private static void stopListening(Connector connector) {
    LaunchCleanup.runEach(connector::shutdown, () -> closeTheListener(connector));
  }

  private static void closeTheListener(Connector connector) {
    if (connector.getTransport() instanceof Channel listening) {
      try {
        listening.close();
      } catch (IOException e) {
        throw new UncheckedIOException("Failed to close sandbox proxy listener " + connector, e);
      }
    }
  }

  static boolean joinThroughInterrupts(Thread stopping, Duration bound) {
    long deadline = System.nanoTime() + bound.toNanos();
    boolean interrupted = false;
    boolean ended = false;
    while (!ended && System.nanoTime() - deadline < 0) {
      try {
        ended = stopping.join(Duration.ofNanos(Math.max(1, deadline - System.nanoTime())));
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
    return ended;
  }
}
