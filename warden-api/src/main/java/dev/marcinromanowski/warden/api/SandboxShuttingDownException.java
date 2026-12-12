package dev.marcinromanowski.warden.api;

import java.io.Serial;

/**
 * Thrown on macOS by {@link SandboxedProcessLauncher#launch} when the JVM began to shut down while the launch was under
 * way. warden released what the launch had built and let no payload go. The calling thread's interrupt status is left
 * as it was.
 */
public final class SandboxShuttingDownException extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Creates the exception with the given message. */
  public SandboxShuttingDownException(String message) {
    super(message);
  }
}
