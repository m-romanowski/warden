package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.SandboxLimits;
import java.net.InetAddress;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.IntUnaryOperator;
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
    Runnable afterCheck,
    IntUnaryOperator portForAttempt,
    Set<Integer> avoidedPorts,
    List<BrokeredUpstream> brokeredUpstreams,
    Consumer<BrokeredState> brokeredSeam
) {

  ProxyAssembly {
    Preconditions.nonNull(upstreamResolver, "upstreamResolver");
    Preconditions.nonNull(server, "server");
    Preconditions.nonNull(preload, "preload");
    Preconditions.nonNull(connectSeam, "connectSeam");
    Preconditions.nonNull(offLoopback, "offLoopback");
    Preconditions.nonNull(wildcards, "wildcards");
    Preconditions.nonNull(afterCheck, "afterCheck");
    Preconditions.nonNull(portForAttempt, "portForAttempt");
    avoidedPorts = Set.copyOf(Preconditions.nonNull(avoidedPorts, "avoidedPorts"));
    brokeredUpstreams = List.copyOf(Preconditions.nonNull(brokeredUpstreams, "brokeredUpstreams"));
    Preconditions.nonNull(brokeredSeam, "brokeredSeam");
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
        WildcardHolds.forThisPlatform(), ProxyAssembly::unheld, _ -> 0, Set.of(), List.of(), ProxyAssembly::undelayed
    );
  }

  ProxyAssembly withPreload(ProxyClassPreload given) {
    return new ProxyAssembly(upstreamResolver, server, given, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck, portForAttempt, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withProxyConnections(int given) {
    return new ProxyAssembly(upstreamResolver, server, preload, given, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck, portForAttempt, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withIdleTimeoutMillis(long given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, given, connectSeam, offLoopback,
        wildcards, afterCheck, portForAttempt, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withConnectSeam(Consumer<String> given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, given, offLoopback, wildcards,
        afterCheck, portForAttempt, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withOffLoopback(Supplier<List<InetAddress>> given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, given,
        wildcards, afterCheck, portForAttempt, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withWildcards(WildcardHolds given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        given, afterCheck, portForAttempt, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withAfterCheck(Runnable given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, given, portForAttempt, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withPortForAttempt(IntUnaryOperator given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck, given, avoidedPorts, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withAvoidedPorts(Set<Integer> given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck, portForAttempt, given, brokeredUpstreams, brokeredSeam);
  }

  ProxyAssembly withBrokeredUpstreams(List<BrokeredUpstream> given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck, portForAttempt, avoidedPorts, given, brokeredSeam);
  }

  ProxyAssembly withBrokeredSeam(Consumer<BrokeredState> given) {
    return new ProxyAssembly(upstreamResolver, server, preload, proxyConnections, idleTimeoutMillis, connectSeam, offLoopback,
        wildcards, afterCheck, portForAttempt, avoidedPorts, brokeredUpstreams, given);
  }

  private static void unheld() {
    return;
  }

  private static void undelayed(BrokeredState next) {
    Preconditions.nonNull(next, "next");
  }

  private static void unseamed(String subject) {
    Preconditions.nonNull(subject, "subject");
  }
}
