package dev.marcinromanowski.warden.api;

import java.io.Serial;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * Thrown by {@link SandboxedProcess#close()} on Linux when the close cannot confirm that the sandbox has ended: its
 * pid-namespace init or the process warden started did not end within the close's bound, or a scan started after the
 * end still found processes carrying the session's label. The sandbox's processes may still be running. macOS does
 * not throw it.
 */
public final class SandboxEndUnconfirmedException extends RuntimeException {

  @Serial
  private static final long serialVersionUID = 1L;

  private static final long NONE = -1;

  private final String sessionId;
  private final long outerPid;
  private final long initPid;
  private final SandboxEndUnconfirmedReason reason;
  private final SandboxEndScanOutcome scan;

  /**
   * Creates the exception for the given session, its outer and init pids (-1 when there is none), the reason the end
   * could not be confirmed, and the last scan's outcome.
   */
  public SandboxEndUnconfirmedException(String sessionId, long outerPid, long initPid, SandboxEndUnconfirmedReason reason,
      SandboxEndScanOutcome scan) {
    super(message(sessionId, outerPid, initPid, reason, scan));
    this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
    this.outerPid = outerPid;
    this.initPid = initPid;
    this.reason = Objects.requireNonNull(reason, "reason");
    this.scan = Objects.requireNonNull(scan, "scan");
  }

  private static String message(String sessionId, long outerPid, long initPid, SandboxEndUnconfirmedReason reason,
      SandboxEndScanOutcome scan) {
    return "the end of sandbox session " + sessionId + " could not be confirmed (" + reason + "), so its processes may still"
        + " be running: outer pid " + (outerPid == NONE ? "none" : outerPid) + ", pid-namespace init " + (initPid == NONE ? "none"
        : initPid) + ", last scan " + scan;
  }

  /** The id of the session whose end could not be confirmed. */
  public String sessionId() {
    return sessionId;
  }

  /** The pid of the process warden started, when one was started. */
  public OptionalLong outerPid() {
    return outerPid == NONE ? OptionalLong.empty() : OptionalLong.of(outerPid);
  }

  /** The pid of the sandbox's pid-namespace init, when one was captured. */
  public OptionalLong initPid() {
    return initPid == NONE ? OptionalLong.empty() : OptionalLong.of(initPid);
  }

  /** Why the end could not be confirmed. */
  public SandboxEndUnconfirmedReason reason() {
    return reason;
  }

  /** The outcome of the last scan for processes carrying the session's label. */
  public SandboxEndScanOutcome scan() {
    return scan;
  }
}
