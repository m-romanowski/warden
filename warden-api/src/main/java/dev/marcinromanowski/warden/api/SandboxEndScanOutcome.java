package dev.marcinromanowski.warden.api;

import java.io.Serial;
import java.io.Serializable;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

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

  private SandboxEndScanOutcome(SandboxEndScanKind kind, List<Long> pids, String reason) {
    this.kind = Objects.requireNonNull(kind, "kind");
    this.pids = pids.stream()
        .mapToLong(Long::longValue)
        .toArray();
    this.reason = Objects.requireNonNull(reason, "reason");
  }

  /** No scan ran. */
  public static SandboxEndScanOutcome notRun() {
    return new SandboxEndScanOutcome(SandboxEndScanKind.NOT_RUN, List.of(), "");
  }

  /** The scan found no process of the session. */
  public static SandboxEndScanOutcome empty() {
    return new SandboxEndScanOutcome(SandboxEndScanKind.EMPTY, List.of(), "");
  }

  /** The scan found the given pids of the session, as the reason says. */
  public static SandboxEndScanOutcome carrying(List<Long> pids, String reason) {
    return new SandboxEndScanOutcome(SandboxEndScanKind.CARRYING, List.copyOf(pids), reason);
  }

  /** The scan could not read the process table, {@code /proc} on Linux, as the reason says. */
  public static SandboxEndScanOutcome unreadable(String reason) {
    return new SandboxEndScanOutcome(SandboxEndScanKind.UNREADABLE, List.of(), reason);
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
