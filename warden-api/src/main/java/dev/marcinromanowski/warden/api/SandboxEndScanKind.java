package dev.marcinromanowski.warden.api;

/**
 * What a scan for a session's processes found: on Linux the processes carrying the session's label, on macOS the
 * session's members.
 */
public enum SandboxEndScanKind {
  /** No scan ran. */
  NOT_RUN,
  /** The scan found no process of the session. */
  EMPTY,
  /** The scan found processes of the session, or its time ended before it had looked at every process. */
  CARRYING,
  /** The scan could not read the process table, {@code /proc} on Linux. */
  UNREADABLE
}
