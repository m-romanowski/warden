package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.unixdomain.server.UnixDomainServerConnector;

final class SandboxProxyServer implements AutoCloseable {

  private static final int EPHEMERAL_PORT = 0;
  private static final long IDLE_TIMEOUT_MILLIS = 300_000L;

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
    ServerConnector connector = new ServerConnector(server);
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
    SandboxForwardProxyHandler forwardHandler = new SandboxForwardProxyHandler(
        requiredRules, requiredAskHandler, requiredAttributionHint, server.getThreadPool(), requiredDiagnostics
    );
    SandboxConnectHandler connectHandler = new SandboxConnectHandler(
        forwardHandler, requiredRules, requiredAskHandler, requiredAttributionHint, requiredDiagnostics
    );
    connectHandler.setIdleTimeout(IDLE_TIMEOUT_MILLIS);
    server.setHandler(connectHandler);
    startServer(server);
    SandboxProxyServer proxyServer = new SandboxProxyServer(server, connector.getLocalPort(), requiredDiagnostics);
    requiredDiagnostics.accept(
        "proxy started port=" + proxyServer.port() + requiredSocketPath.map(path -> " unixDomainSocket=" + path)
            .orElse("")
    );
    return proxyServer;
  }

  private static void addUnixDomainConnector(Server server, Path socketPath) {
    UnixDomainServerConnector unixDomainConnector = new UnixDomainServerConnector(server, new HttpConnectionFactory());
    unixDomainConnector.setUnixDomainPath(socketPath);
    unixDomainConnector.setIdleTimeout(IDLE_TIMEOUT_MILLIS);
    server.addConnector(unixDomainConnector);
  }

  int port() {
    return boundPort;
  }

  @Override
  public void close() {
    stopServer(server);
    diagnostics.accept("proxy stopped port=" + boundPort);
  }

  private static void startServer(Server server) {
    try {
      server.start();
    } catch (Exception e) {
      throw new SandboxEstablishmentException("Failed to start sandbox proxy server", e);
    }
  }

  private static void stopServer(Server server) {
    try {
      server.stop();
    } catch (Exception e) {
      throw new IllegalStateException("Failed to stop sandbox proxy server", e);
    }
  }
}
