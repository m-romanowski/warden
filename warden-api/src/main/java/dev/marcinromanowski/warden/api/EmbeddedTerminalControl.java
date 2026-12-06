package dev.marcinromanowski.warden.api;

/** Controls a payload in the embedder's PTY without suspending the embedder JVM. */
public interface EmbeddedTerminalControl {
  /** Observes the terminal payload; a failed observation is UNAVAILABLE, never RUNNING. */
  EmbeddedTerminalState state();

  /**
   * Resumes the verified foreground payload group, preserving its terminal modes.
   * Refuses if the session has closed or control/ownership cannot be verified.
   * Linux requires kernel 6.9+ group pidfds and native access for warden-core.
   * This requests continuation; poll state() to observe the resulting state.
   */
  void resume();
}
