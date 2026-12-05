package dev.marcinromanowski.warden.core;

import java.io.Serial;

final class SandboxProxyClosedException extends IllegalStateException {

  @Serial
  private static final long serialVersionUID = 1L;

  SandboxProxyClosedException() {
    super("the sandbox proxy is closed");
  }
}
