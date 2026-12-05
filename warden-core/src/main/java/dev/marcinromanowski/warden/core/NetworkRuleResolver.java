package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.util.List;

final class NetworkRuleResolver {

  private NetworkRuleResolver() {
  }

  static Decision resolve(List<NetworkRule> rules, CanonicalHost host, int port) {
    Preconditions.nonNull(host, "host");
    for (NetworkRule rule : Preconditions.nonNull(rules, "rules")) {
      if (matches(rule, host, port)) {
        return rule.decision();
      }
    }
    return Decision.ASK;
  }

  private static boolean matches(NetworkRule rule, CanonicalHost host, int port) {
    boolean hostMatches = rule.decision() == Decision.DENY
        ? NetworkDenySpellings.covers(rule.hostPattern(), host)
        : NetworkHostMatcher.matches(rule.hostPattern(), host);
    if (!hostMatches) {
      return false;
    }
    return rule.port()
        .map(rulePort -> rulePort == port)
        .orElse(true);
  }
}
