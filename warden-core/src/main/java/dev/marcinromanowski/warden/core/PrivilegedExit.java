package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.List;

record PrivilegedExit(List<String> command, int code, String output) {

  SandboxEstablishmentException failure() {
    return new SandboxEstablishmentException("Privileged command failed (exit=" + code + "): " + command + " output: " + output);
  }
}
