package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.nio.channels.Channel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.unixdomain.server.UnixDomainServerConnector;
import org.eclipse.jetty.util.thread.QueuedThreadPool;

final class SandboxProxyServer implements AutoCloseable {

  private static final int EPHEMERAL_PORT = 0;
  private static final long IDLE_TIMEOUT_MILLIS = 300_000L;
  private static final Duration STOP_MARGIN = Duration.ofSeconds(1);
  private static final int ACCEPTOR_THREADS = 1;
  private static final int DEFAULT_SELECTORS = -1;

  private final Server server;
  private final int boundPort;
  private final Consumer<String> diagnostics;

  private SandboxProxyServer(Server server, int boundPort, Consumer<String> diagnostics) {
    this.server = server;
    this.boundPort = boundPort;
    this.diagnostics = diagnostics;
  }

  static SandboxProxyServer start(
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics
  ) {
    return start(networkRules, askHandler, attributionHint, diagnostics, Optional.empty());
  }

  static SandboxProxyServer start(
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics,
      Optional<Path> unixDomainSocketPath
  ) {
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server, ACCEPTOR_THREADS, DEFAULT_SELECTORS);
    connector.setHost(
        InetAddress.getLoopbackAddress()
            .getHostAddress()
    );
    connector.setPort(EPHEMERAL_PORT);
    connector.setIdleTimeout(IDLE_TIMEOUT_MILLIS);
    server.addConnector(connector);
    Optional<Path> requiredSocketPath = Preconditions.nonNull(unixDomainSocketPath, "unixDomainSocketPath");
    requiredSocketPath.ifPresent(socketPath -> addUnixDomainConnector(server, socketPath));
    List<NetworkRule> requiredRules = List.copyOf(Preconditions.nonNull(networkRules, "networkRules"));
    Optional<NetworkAskHandler> requiredAskHandler = Preconditions.nonNull(askHandler, "askHandler");
    String requiredAttributionHint = Preconditions.nonNull(attributionHint, "attributionHint");
    Consumer<String> requiredDiagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
    Consumer<String> requestDiagnostics = new UnattendedDiagnostics(requiredDiagnostics);
    SandboxForwardProxyHandler forwardHandler = new SandboxForwardProxyHandler(
        requiredRules, requiredAskHandler, requiredAttributionHint, server.getThreadPool(), requestDiagnostics
    );
    SandboxConnectHandler connectHandler = new SandboxConnectHandler(
        forwardHandler, requiredRules, requiredAskHandler, requiredAttributionHint, requestDiagnostics
    );
    connectHandler.setIdleTimeout(IDLE_TIMEOUT_MILLIS);
    server.setHandler(connectHandler);
    startServer(server);
    SandboxProxyServer proxyServer = new SandboxProxyServer(server, connector.getLocalPort(), requiredDiagnostics);
    try {
      requiredDiagnostics.accept(
          "proxy started port=" + proxyServer.port() + requiredSocketPath.map(path -> " unixDomainSocket=" + path)
              .orElse("")
      );
    } catch (Throwable startFailure) {
      LaunchCleanup.releaseOnto(startFailure, () -> stopServer(server));
      throw startFailure;
    }
    return proxyServer;
  }

  private static void addUnixDomainConnector(Server server, Path socketPath) {
    UnixDomainServerConnector unixDomainConnector = new UnixDomainServerConnector(server, ACCEPTOR_THREADS, DEFAULT_SELECTORS,
        new HttpConnectionFactory());
    unixDomainConnector.setUnixDomainPath(socketPath);
    unixDomainConnector.setIdleTimeout(IDLE_TIMEOUT_MILLIS);
    server.addConnector(unixDomainConnector);
  }

  int port() {
    return boundPort;
  }

  @Override
  public void close() {
    LaunchCleanup.runEach(() -> stopServer(server), () -> diagnostics.accept("proxy stopped port=" + boundPort));
  }

  static void startServer(Server server) {
    requireAnAcceptorThreadEach(server);
    boolean interrupted = Thread.currentThread()
        .isInterrupted();
    try {
      server.start();
    } catch (Exception e) {
      SandboxEstablishmentException startFailure = new SandboxEstablishmentException("Failed to start sandbox proxy server", e);
      LaunchCleanup.releaseOnto(startFailure, () -> stopServer(server));
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
      throw startFailure;
    } catch (Error startFailure) {
      LaunchCleanup.releaseOnto(startFailure, () -> stopServer(server));
      throw startFailure;
    }
  }

  private static void requireAnAcceptorThreadEach(Server server) {
    for (Connector connector : server.getConnectors()) {
      if (!(connector instanceof AbstractConnector accepting) || accepting.getAcceptors() < ACCEPTOR_THREADS) {
        throw new IllegalStateException("Sandbox proxy connector " + connector + " has no acceptor thread of its own, so"
            + " closing its listener could leave it accepting until Jetty's selector got to it");
      }
    }
  }

  static void stopServer(Server server) {
    LaunchCleanup.runEach(() -> stopListening(server), () -> stopWithinItsBound(server));
  }

  private static void stopWithinItsBound(Server server) {
    long jettyStopTimeout = Math.max(server.getStopTimeout(), server.getThreadPool() instanceof QueuedThreadPool pool
        ? pool.getStopTimeout() : 0);
    Duration bound = Duration.ofMillis(jettyStopTimeout)
        .plus(STOP_MARGIN);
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
