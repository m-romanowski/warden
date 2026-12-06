package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.time.Instant;

record MacOsProcessIdentity(ProcessHandle handle, Instant started) {
  static MacOsProcessIdentity capture(long pid) {
    ProcessHandle handle = ProcessHandle.of(pid)
        .orElseThrow(() ->
            new SandboxEstablishmentException("macOS monitor helper ended before identity handover"));
    Instant started = handle.info()
        .startInstant()
        .orElseThrow(() ->
            new SandboxEstablishmentException("macOS monitor helper has no process birth time"));
    return new MacOsProcessIdentity(handle, started);
  }

  boolean matches(ProcessHandle candidate) {
    return candidate.pid() == handle.pid() && candidate.info()
        .startInstant()
        .filter(started::equals)
        .isPresent();
  }
}
