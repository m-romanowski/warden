package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.Optional;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.ConnectionMetaData;
import org.eclipse.jetty.server.NetworkConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;

final class ProxyOwnAddress {

  private static final String UNSPECIFIED = "0.0.0.0";

  private final ExchangeLines lines;
  private final Optional<InetSocketAddress> reachedAt;

  ProxyOwnAddress(ExchangeLines lines, Optional<InetSocketAddress> reachedAt) {
    this.lines = Preconditions.nonNull(lines, "lines");
    this.reachedAt = Preconditions.nonNull(reachedAt, "reachedAt");
  }

  boolean refusedAsTarget(Request request, Response response, Callback callback, CanonicalHost host, int port) {
    if (!named(request, host, port)) {
      return false;
    }
    ClientExchange exchange = lines.of(request);
    exchange.refused(exchange.subject(), HttpStatus.FORBIDDEN_403 + " the target is the sandbox proxy itself");
    SandboxRefusal.write(request, response, callback);
    return true;
  }

  private boolean named(Request request, CanonicalHost host, int port) {
    return reachedAt.map(bridge -> bridge.getPort() == port && (sameAddress(host, bridge.getAddress()) || UNSPECIFIED.equals(host.text())))
        .orElseGet(() -> namesTheListener(request.getConnectionMetaData(), host, port));
  }

  private static boolean namesTheListener(ConnectionMetaData connection, CanonicalHost host, int port) {
    boolean onListenerPort = Arrays.stream(connection.getConnector()
            .getServer()
            .getConnectors())
        .anyMatch(listener -> listener instanceof NetworkConnector network && network.getLocalPort() == port);
    return onListenerPort || connection.getLocalSocketAddress() instanceof InetSocketAddress local
        && sameAddress(host, local.getAddress());
  }

  private static boolean sameAddress(CanonicalHost host, InetAddress local) {
    return host.text()
        .equals(local.getHostAddress());
  }
}
