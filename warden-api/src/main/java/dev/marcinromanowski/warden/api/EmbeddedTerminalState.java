package dev.marcinromanowski.warden.api;

/** The current state observed through an embedded session's terminal control. */
public enum EmbeddedTerminalState {
  /** The terminal payload is observed running. */
  RUNNING,
  /** The terminal payload is observed stopped. */
  STOPPED,
  /** The payload has exited. */
  EXITED,
  /** The session's control or process identity cannot currently be verified. */
  UNAVAILABLE
}
