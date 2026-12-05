package dev.marcinromanowski.warden.core;

import java.util.List;

record TrustdTraffic(String payloadOutput, List<String> received, List<String> senders) {

  boolean reachedTheListener() {
    return !received.isEmpty();
  }

  boolean fetchedMetadataThroughTrustd() {
    return received.stream()
        .anyMatch(request -> request.contains("/ocsp/") || request.contains("/issuer"))
        && carriedByTrustd();
  }

  boolean carriedByTrustd() {
    return senders.stream()
        .anyMatch(sender -> sender.contains("trustd"));
  }
}
