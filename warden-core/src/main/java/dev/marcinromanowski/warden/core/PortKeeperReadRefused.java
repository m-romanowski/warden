package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.Serial;

final class PortKeeperReadRefused extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 1L;

  private final int bytes;
  private final int errno;

  PortKeeperReadRefused(int pid, int bytes, int errno) {
    super("Cannot read the macOS process identity of pid " + pid + ": bytes=" + bytes + " errno=" + errno);
    this.bytes = bytes;
    this.errno = errno;
  }

  int bytes() {
    return bytes;
  }

  int errno() {
    return errno;
  }
}
