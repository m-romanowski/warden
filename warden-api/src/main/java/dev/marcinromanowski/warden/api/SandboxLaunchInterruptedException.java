package dev.marcinromanowski.warden.api;

import java.io.Serial;

/**
 * Thrown when the thread that called {@link SandboxedProcessLauncher#launch} was interrupted before warden handed the
 * payload over. warden released what the launch had built and let no payload go, the cause is the
 * {@link InterruptedException} and the thread keeps its interrupt status.
 */
public class SandboxLaunchInterruptedException extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Creates the exception with the given message and the interruption that caused it. */
  public SandboxLaunchInterruptedException(String message, InterruptedException cause) {
    super(message, cause);
  }
}
