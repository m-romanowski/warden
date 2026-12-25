package dev.marcinromanowski.warden.api;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * An allow/deny rule for network egress, matched against a host pattern and an optional port.
 *
 * @param hostPattern a host pattern in one grammar: a host {@link CanonicalHost} reads, {@code "*."}
 *     and a name suffix for every name strictly below it, or {@code "*"} for every host. The rule keeps
 *     it in the spelling a request is read into, a name in its ASCII form, so a rule and a request meet
 *     in one spelling. Anything else is refused here with a message naming what it is: a port, a URL,
 *     a path, whitespace, a wildcard elsewhere, a host no request can name, or a name under the reserved
 *     {@code invalid}, which the proxy decides before any rule
 * @param port the specific port this rule is scoped to, or empty for any port
 * @param decision whether a matching connection attempt is allowed or denied
 * @param reason a short, human-readable reason
 */
public record NetworkRule(
    String hostPattern,
    Optional<Integer> port,
    Decision decision,
    String reason
) {

  private static final String ANY_HOST = "*";
  private static final String SUBDOMAIN_PREFIX = "*.";
  private static final Pattern HOST_AND_PORT = Pattern.compile("(\\[[^\\]]*]|[^:\\[\\]]+):[0-9]+");

  /** Validates the components above. */
  public NetworkRule {
    hostPattern = Preconditions.nonBlank(hostPattern, "hostPattern");
    hostPattern = canonicalPattern(hostPattern);
    port = Preconditions.nonNull(port, "port");
    port.ifPresent(value -> Preconditions.validPort(value, "port"));
    decision = Preconditions.nonNull(decision, "decision");
    if (decision == Decision.ALLOW_EXCEPTION) {
      throw new IllegalArgumentException(
          "ALLOW_EXCEPTION is a filesystem decision - the parser refuses priority= on a network rule,"
              + " and every network consumer here would read it as a refusal"
      );
    }
    reason = Preconditions.nonBlank(reason, "reason");
  }

  private static String canonicalPattern(String hostPattern) {
    if (ANY_HOST.equals(hostPattern)) {
      return ANY_HOST;
    }
    if (hostPattern.chars()
        .anyMatch(Character::isWhitespace)) {
      throw refusedPattern(hostPattern, "it contains whitespace");
    }
    if (hostPattern.contains("://")) {
      throw refusedPattern(hostPattern, "it is a URL, and a rule names only a host");
    }
    if (hostPattern.indexOf('/') >= 0) {
      throw refusedPattern(hostPattern, "it names a path, and a rule names only a host");
    }
    if (HOST_AND_PORT.matcher(hostPattern)
        .matches()) {
      throw refusedPattern(hostPattern, "it names a port, which belongs in the rule's port");
    }
    boolean subdomains = hostPattern.startsWith(SUBDOMAIN_PREFIX);
    String host = subdomains ? hostPattern.substring(SUBDOMAIN_PREFIX.length()) : hostPattern;
    if (host.indexOf('*') >= 0) {
      throw refusedPattern(hostPattern, "a wildcard stands only alone or as a leading *.");
    }
    String name;
    try {
      name = subdomains ? CanonicalHost.nameSuffix(host) : CanonicalHost.of(host)
          .text();
    } catch (IllegalArgumentException unreadable) {
      throw refusedPattern(hostPattern, "its host is unreadable, " + unreadable.getMessage());
    }
    if (CanonicalHost.namesInvalidDomain(name)) {
      throw refusedPattern(hostPattern, "it is under the reserved .invalid name, which the proxy decides before any rule");
    }
    return subdomains ? SUBDOMAIN_PREFIX + name : name;
  }

  private static IllegalArgumentException refusedPattern(String hostPattern, String reason) {
    return new IllegalArgumentException("hostPattern " + hostPattern + " is outside the rule grammar: " + reason);
  }

  /** An {@code ALLOW} rule for the given host, any port. */
  public static NetworkRule allowHost(String hostPattern, String reason) {
    return new NetworkRule(hostPattern, Optional.empty(), Decision.ALLOW, reason);
  }

  /** An {@code ALLOW} rule for the given host and port. */
  public static NetworkRule allowHost(String hostPattern, int port, String reason) {
    return new NetworkRule(hostPattern, Optional.of(port), Decision.ALLOW, reason);
  }

  /** A {@code DENY} rule matching every host and port. */
  public static NetworkRule denyAll(String reason) {
    return new NetworkRule("*", Optional.empty(), Decision.DENY, reason);
  }
}
