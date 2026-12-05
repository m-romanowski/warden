package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;

final class NetworkHostMatcher {

  private static final String WILDCARD_PREFIX = "*.";
  private static final String ANY_HOST = "*";

  private NetworkHostMatcher() {
  }

  static boolean matches(String canonicalPattern, CanonicalHost candidate) {
    String requiredPattern = Preconditions.nonBlank(canonicalPattern, "canonicalPattern");
    String candidateText = Preconditions.nonNull(candidate, "candidate")
        .text();
    if (ANY_HOST.equals(requiredPattern)) {
      return true;
    }
    if (requiredPattern.startsWith(WILDCARD_PREFIX)) {
      String suffix = requiredPattern.substring(1);
      return !candidate.isAddressLiteral() && candidateText.length() > suffix.length() && candidateText.endsWith(suffix);
    }
    return candidateText.equals(requiredPattern);
  }
}
