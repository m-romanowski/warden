package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.util.List;
import java.util.Optional;

record PrivilegedExit(List<String> command, int code, String output, Optional<IOException> brokenInput) {

  SandboxEstablishmentException failure() {
    SandboxEstablishmentException failure = new SandboxEstablishmentException(
        "Privileged command failed (exit=" + code + "): " + command + " output: " + output);
    brokenInput.ifPresent(failure::addSuppressed);
    return failure;
  }
}
