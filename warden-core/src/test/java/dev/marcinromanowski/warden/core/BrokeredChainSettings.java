package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import org.eclipse.jetty.server.Server;

record BrokeredChainSettings(
    List<BrokeredUpstream> upstreams,
    List<NetworkRule> rules,
    Optional<NetworkAskHandler> ask,
    ReportingResolver resolver,
    Server server,
    long idleMillis,
    boolean overSockets,
    boolean unsafeUris,
    Consumer<BrokeredState> beforeDecision,
    Consumer<String> consumer
) {

  static final ReportingResolver EVERY_HOST_ON_LOOPBACK = ReportedResolver.of((host, port, context, promise) ->
      promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))));

  static BrokeredChainSettings of(List<BrokeredUpstream> upstreams) {
    return new BrokeredChainSettings(upstreams, List.of(), Optional.empty(), EVERY_HOST_ON_LOOPBACK, new Server(),
        SandboxProxyServer.IDLE_TIMEOUT_MILLIS, false, false, BrokeredChainSettings::undelayed, line -> {
        });
  }

  BrokeredChainSettings withAsk(NetworkAskHandler given, ReportingResolver lookups) {
    return new BrokeredChainSettings(upstreams, rules, Optional.of(given), lookups, server,
        idleMillis, overSockets, unsafeUris, beforeDecision, consumer);
  }

  BrokeredChainSettings withRules(List<NetworkRule> given) {
    return new BrokeredChainSettings(upstreams, given, ask, resolver, server,
        idleMillis, overSockets, unsafeUris, beforeDecision, consumer);
  }

  BrokeredChainSettings withServer(Server given) {
    return new BrokeredChainSettings(upstreams, rules, ask, resolver, given, idleMillis, overSockets, unsafeUris, beforeDecision, consumer);
  }

  BrokeredChainSettings withIdleMillis(long given) {
    return new BrokeredChainSettings(upstreams, rules, ask, resolver, server, given, overSockets, unsafeUris, beforeDecision, consumer);
  }

  BrokeredChainSettings withDecisionPause(Consumer<BrokeredState> given) {
    return new BrokeredChainSettings(upstreams, rules, ask, resolver, server, idleMillis, overSockets, unsafeUris, given, consumer);
  }

  BrokeredChainSettings withSockets() {
    return new BrokeredChainSettings(upstreams, rules, ask, resolver, server, idleMillis, true, unsafeUris, beforeDecision, consumer);
  }

  BrokeredChainSettings withUnsafeUris() {
    return new BrokeredChainSettings(upstreams, rules, ask, resolver, server, idleMillis, overSockets, true, beforeDecision, consumer);
  }

  BrokeredChainSettings withConsumer(Consumer<String> given) {
    return new BrokeredChainSettings(upstreams, rules, ask, resolver, server, idleMillis, overSockets, unsafeUris, beforeDecision, given);
  }

  private static void undelayed(BrokeredState next) {
    return;
  }
}
