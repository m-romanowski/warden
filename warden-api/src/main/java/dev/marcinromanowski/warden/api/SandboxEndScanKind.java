package dev.marcinromanowski.warden.api;

/** What a scan for processes carrying a Linux session's label found. */
public enum SandboxEndScanKind {
  /** No scan ran. */
  NOT_RUN,
  /** No process carried the session's label. */
  EMPTY,
  /** Processes carried the session's label. */
  CARRYING,
  /** The scan could not read {@code /proc}. */
  UNREADABLE
}
