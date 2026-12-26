package dev.marcinromanowski.warden.api;

import java.io.Serial;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.stream.Collectors;

/**
 * Thrown by {@link SandboxedProcess#close()} when the close cannot confirm that the sandbox has ended: its session root
 * or the process warden started did not end within the close's bound, or a scan started after the end still found processes of
 * the session or had no time to look at every process. They may still be running, {@link #pids()} names those warden found.
 */
public final class SandboxEndUnconfirmedException extends RuntimeException {

  @Serial
  private static final long serialVersionUID = 2L;

  private static final long NONE = -1;
  private static final int PIDS_IN_MESSAGE = 16;

  private final String sessionId;
  private final long outerPid;
  private final long initPid;
  private final SandboxEndUnconfirmedReason reason;
  private final SandboxEndScanOutcome scan;
  private final long[] pids;

  /**
   * Creates the exception for the given session, its outer and session root pids (-1 when there is none), the reason
   * the end could not be confirmed, and the last scan's outcome, whose pids are the ones left.
   */
  public SandboxEndUnconfirmedException(String sessionId, long outerPid, long initPid, SandboxEndUnconfirmedReason reason,
      SandboxEndScanOutcome scan) {
    this(sessionId, outerPid, initPid, reason, scan, Objects.requireNonNull(scan, "scan")
        .pids());
  }

  /**
   * Creates the exception for the given session, its outer and session root pids (-1 when there is none), the reason
   * the end could not be confirmed, the last scan's outcome, and every pid warden found left.
   */
  public SandboxEndUnconfirmedException(String sessionId, long outerPid, long initPid, SandboxEndUnconfirmedReason reason,
      SandboxEndScanOutcome scan, List<Long> pids) {
    super(message(sessionId, outerPid, initPid, reason, scan, pids));
    this.sessionId = sessionId;
    this.outerPid = outerPid;
    this.initPid = initPid;
    this.reason = reason;
    this.scan = scan;
    this.pids = pids.stream()
        .mapToLong(Long::longValue)
        .toArray();
  }

  private static String message(String sessionId, long outerPid, long initPid, SandboxEndUnconfirmedReason reason,
      SandboxEndScanOutcome scan, List<Long> pids) {
    Objects.requireNonNull(sessionId, "sessionId");
    Objects.requireNonNull(reason, "reason");
    Objects.requireNonNull(scan, "scan");
    Objects.requireNonNull(pids, "pids");
    String shown = pids.stream()
        .limit(PIDS_IN_MESSAGE)
        .map(String::valueOf)
        .collect(Collectors.joining(", ", "[", pids.size() > PIDS_IN_MESSAGE ? ", and " + (pids.size() - PIDS_IN_MESSAGE)
            + " more]" : "]"));
    return "the end of sandbox session " + sessionId + " could not be confirmed (" + reason + "), so its processes may still"
        + " be running: outer pid " + (outerPid == NONE ? "none" : outerPid) + ", session root pid " + (initPid == NONE
        ? "none" : initPid) + ", last scan " + scan.kind() + (scan.reason()
        .isEmpty() ? "" : " (" + scan.reason() + ")") + ", pids left " + shown;
  }

  /** The id of the session whose end could not be confirmed. */
  public String sessionId() {
    return sessionId;
  }

  /** The pid of the process warden started, when one was started. */
  public OptionalLong outerPid() {
    return outerPid == NONE ? OptionalLong.empty() : OptionalLong.of(outerPid);
  }

  /**
   * The pid of the session's root, when warden knows it: on Linux the sandbox's pid-namespace init, on macOS the root
   * the session's monitor enrolled.
   */
  public OptionalLong initPid() {
    return initPid == NONE ? OptionalLong.empty() : OptionalLong.of(initPid);
  }

  /** Why the end could not be confirmed. */
  public SandboxEndUnconfirmedReason reason() {
    return reason;
  }

  /** The outcome of the last scan for the session's processes. */
  public SandboxEndScanOutcome scan() {
    return scan;
  }

  /** Every pid warden found left of the session, however many. The message names at most the first sixteen. */
  public List<Long> pids() {
    return Arrays.stream(pids)
        .boxed()
        .toList();
  }
}
