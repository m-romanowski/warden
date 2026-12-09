package dev.marcinromanowski.warden.api;

import java.io.Serial;

/**
 * Thrown when the thread that called {@link SandboxedProcessLauncher#launch} was interrupted before warden handed the
 * payload over. warden released what the launch had built, the cause is the {@link InterruptedException} and the thread
 * keeps its interrupt status. On Linux no payload ran. On macOS the session's monitor lets the payload start under its
 * profile once it enrolled the payload's root, which comes before the handover, so an interrupt after that point also
 * stops a payload that already started, and nothing of it is left.
 */
public class SandboxLaunchInterruptedException extends SandboxEstablishmentException {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Creates the exception with the given message and the interruption that caused it. */
  public SandboxLaunchInterruptedException(String message, InterruptedException cause) {
    super(message, cause);
  }
}
