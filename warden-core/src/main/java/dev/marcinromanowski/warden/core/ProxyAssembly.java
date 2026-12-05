package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLimits;
import java.net.InetAddress;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.eclipse.jetty.server.Server;

record ProxyAssembly(
    ReportingResolver upstreamResolver,
    Server server,
    ProxyClassPreload preload,
    int proxyConnections,
    long idleTimeoutMillis,
    Consumer<String> connectSeam,
    Supplier<List<InetAddress>> offLoopback,
    WildcardHolds wildcards,
    Runnable afterCheck
) {

  ProxyAssembly {
    Preconditions.nonNull(upstreamResolver, "upstreamResolver");
    Preconditions.nonNull(server, "server");
    Preconditions.nonNull(preload, "preload");
    Preconditions.nonNull(connectSeam, "connectSeam");
    Preconditions.nonNull(offLoopback, "offLoopback");
    Preconditions.nonNull(wildcards, "wildcards");
    Preconditions.nonNull(afterCheck, "afterCheck");
    if (proxyConnections < 1) {
      throw new IllegalArgumentException("a proxy serves at least one connection");
    }
    if (idleTimeoutMillis < 1) {
      throw new IllegalArgumentException("a proxy's idle timeout is at least one millisecond");
    }
  }

  static ProxyAssembly of(ReportingResolver upstreamResolver, Server server) {
    return new ProxyAssembly(
        upstreamResolver, server, ProxyClassPreload.ofThisLoader(), SandboxLimits.DEFAULT_PROXY_CONNECTIONS,
        SandboxProxyServer.IDLE_TIMEOUT_MILLIS, ProxyAssembly::unseamed, ProxyPortHold::offLoopbackAddresses,
        WildcardHolds.forThisPlatform(), ProxyAssembly::unheld
    );
  }

  ProxyAssembly withPreload(ProxyClassPreload given) {
    return new ProxyAssembly(upstreamResolver, server, given, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck);
  }

  ProxyAssembly withProxyConnections(int given) {
    return new ProxyAssembly(upstreamResolver, server, preload, given, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck);
  }

  ProxyAssembly withIdleTimeoutMillis(long given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, given, connectSeam, offLoopback,
        wildcards, afterCheck);
  }

  ProxyAssembly withConnectSeam(Consumer<String> given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, given, offLoopback, wildcards,
        afterCheck);
  }

  ProxyAssembly withOffLoopback(Supplier<List<InetAddress>> given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, given,
        wildcards, afterCheck);
  }

  ProxyAssembly withWildcards(WildcardHolds given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        given, afterCheck);
  }

  ProxyAssembly withAfterCheck(Runnable given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, given);
  }

  private static void unheld() {
    return;
  }

  private static void unseamed(String subject) {
    Preconditions.nonNull(subject, "subject");
  }
}
