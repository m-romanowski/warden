package dev.marcinromanowski.warden.api;

/** The terminal supplied to the sandboxed command. */
public enum TerminalMode {
  /** Detach the session, pipe stdin and log stdout/stderr, without opening or controlling a terminal. */
  NONE,
  /** Inherit terminal descriptors 0, 1 and 2. Refused if a terminal is unavailable. */
  INHERIT,
  /** Use a PTY created by the embedder through {@link EmbeddedTerminalStarter}. */
  EMBEDDED
}
