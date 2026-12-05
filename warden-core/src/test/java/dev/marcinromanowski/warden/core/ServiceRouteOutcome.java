package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;

record ServiceRouteOutcome(long pid, long lastPid, Optional<Integer> exitCode, String output, List<String> proxyLines) {

  boolean ranIn(SandboxReport report) {
    return report.pid() >= pid && report.pid() <= lastPid;
  }

  boolean proxyRefusedThePrivateTarget(String requestLine) {
    return proxyLines.stream()
        .anyMatch(line -> line.startsWith(requestLine + " refused=private-or-local-address "));
  }
}
