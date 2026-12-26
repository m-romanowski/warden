package dev.marcinromanowski.warden.api;

import java.io.Serial;
import java.io.Serializable;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The outcome of the scan for a session's processes, as {@link SandboxEndUnconfirmedException} reports it: the kind,
 * the pids found, and the reason the scan gave. On Linux the scan looks for processes carrying the session's label, on
 * macOS for the session's members.
 */
public final class SandboxEndScanOutcome implements Serializable {

  @Serial
  private static final long serialVersionUID = 1L;

  private final SandboxEndScanKind kind;
  private final long[] pids;
  private final String reason;
  private final Throwable cause;

  private SandboxEndScanOutcome(SandboxEndScanKind kind, List<Long> pids, String reason, Throwable cause) {
    this.kind = Objects.requireNonNull(kind, "kind");
    this.pids = pids.stream()
        .mapToLong(Long::longValue)
        .toArray();
    this.reason = Objects.requireNonNull(reason, "reason");
    this.cause = cause;
  }

  /** No scan ran. */
  public static SandboxEndScanOutcome notRun() {
    return new SandboxEndScanOutcome(SandboxEndScanKind.NOT_RUN, List.of(), "", null);
  }

  /** The scan found no process of the session. */
  public static SandboxEndScanOutcome empty() {
    return new SandboxEndScanOutcome(SandboxEndScanKind.EMPTY, List.of(), "", null);
  }

  /** The scan found the given pids of the session, none when it only ran out of time, as the reason says. */
  public static SandboxEndScanOutcome carrying(List<Long> pids, String reason) {
    return new SandboxEndScanOutcome(SandboxEndScanKind.CARRYING, List.copyOf(pids), reason, null);
  }

  /** The scan could not read the process table, {@code /proc} on Linux, as the reason says. */
  public static SandboxEndScanOutcome unreadable(String reason) {
    return new SandboxEndScanOutcome(SandboxEndScanKind.UNREADABLE, List.of(), reason, null);
  }

  /** The scan threw the given exception, so it could not read the process table, as the reason says. */
  public static SandboxEndScanOutcome unreadable(String reason, Throwable cause) {
    return new SandboxEndScanOutcome(SandboxEndScanKind.UNREADABLE, List.of(), reason, Objects.requireNonNull(cause, "cause"));
  }

  /** What the scan threw, for an unreadable outcome of a scan that threw, empty otherwise. */
  public Optional<Throwable> cause() {
    return Optional.ofNullable(cause);
  }

  /** The kind of outcome. */
  public SandboxEndScanKind kind() {
    return kind;
  }

  /** The pids the scan found, empty unless the kind is {@link SandboxEndScanKind#CARRYING}. */
  public List<Long> pids() {
    return Arrays.stream(pids)
        .boxed()
        .toList();
  }

  /** The scan's own words for a carrying or unreadable outcome, empty otherwise. */
  public String reason() {
    return reason;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof SandboxEndScanOutcome that && kind == that.kind && Arrays.equals(pids, that.pids)
        && reason.equals(that.reason);
  }

  @Override
  public int hashCode() {
    return Objects.hash(kind, Arrays.hashCode(pids), reason);
  }

  @Override
  public String toString() {
    return kind + (pids.length == 0 ? "" : " " + pids()) + (reason.isEmpty() ? "" : ": " + reason);
  }
}
