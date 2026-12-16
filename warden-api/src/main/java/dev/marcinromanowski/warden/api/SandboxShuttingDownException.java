package dev.marcinromanowski.warden.api;

import java.io.Serial;

/**
 * Thrown on macOS by {@link SandboxedProcessLauncher#launch} when the launch reaches its payload start once warden's
 * shutdown hook has started closing sessions, or when the JVM refuses warden's shutdown hook. No payload of that launch
 * started. Cleanup failures of the refused launch are suppressed onto it. The calling thread's interrupt status is left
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
