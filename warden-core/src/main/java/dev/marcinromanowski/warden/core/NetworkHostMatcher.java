package dev.marcinromanowski.warden.core;

import java.util.Locale;

final class NetworkHostMatcher {

  private static final String WILDCARD_PREFIX = "*.";
  private static final String ANY_HOST = "*";

  private NetworkHostMatcher() {
  }

  static boolean matches(String hostPattern, String candidateHost) {
    String normalizedPattern = Preconditions.nonBlank(hostPattern, "hostPattern")
        .toLowerCase(Locale.ROOT);
    String normalizedCandidate = Preconditions.nonBlank(candidateHost, "candidateHost")
        .toLowerCase(Locale.ROOT);
    if (ANY_HOST.equals(normalizedPattern)) {
      return true;
    }
    if (normalizedPattern.startsWith(WILDCARD_PREFIX)) {
      String suffix = normalizedPattern.substring(1);
      return normalizedCandidate.length() > suffix.length() && normalizedCandidate.endsWith(suffix);
    }
    return normalizedCandidate.equals(normalizedPattern);
  }
}
