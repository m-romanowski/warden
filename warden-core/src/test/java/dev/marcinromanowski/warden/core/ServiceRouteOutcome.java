package dev.marcinromanowski.warden.core;

import java.util.Optional;

record ServiceRouteOutcome(long pid, long lastPid, Optional<Integer> exitCode, String output) {

  boolean ranIn(SandboxReport report) {
    return report.pid() >= pid && report.pid() <= lastPid;
  }
}
