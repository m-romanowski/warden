package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

final class AddressRules {

  private static final String ANY_HOST = "*";
  private static final String WILDCARD_PREFIX = "*.";

  private final List<NetworkRule> addressRules;

  AddressRules(List<NetworkRule> networkRules) {
    this.addressRules = Preconditions.nonNull(networkRules, "networkRules")
        .stream()
        .filter(AddressRules::namesAnAddress)
        .toList();
  }

  Optional<InetAddress> firstDenied(List<InetAddress> addresses, int port) {
    return addresses.stream()
        .filter(address -> denied(address, port))
        .findFirst();
  }

  private boolean denied(InetAddress resolved, int port) {
    List<NetworkRule> onThePort = addressRules.stream()
        .filter(rule -> rule.port()
            .map(rulePort -> rulePort == port)
            .orElse(true))
        .toList();
    return onThePort.stream()
        .filter(rule -> Arrays.equals(ruleAddress(rule), resolved.getAddress()))
        .findFirst()
        .or(() -> onThePort.stream()
            .filter(rule -> SandboxDnsResolution.sameIpv4Address(resolved, InetAddress.ofLiteral(rule.hostPattern())))
            .findFirst())
        .map(rule -> rule.decision() == Decision.DENY)
        .orElse(false);
  }

  private static byte[] ruleAddress(NetworkRule rule) {
    return InetAddress.ofLiteral(rule.hostPattern())
        .getAddress();
  }

  private static boolean namesAnAddress(NetworkRule rule) {
    String pattern = rule.hostPattern();
    return !ANY_HOST.equals(pattern) && !pattern.startsWith(WILDCARD_PREFIX) && CanonicalHost.of(pattern)
        .isAddressLiteral();
  }
}
