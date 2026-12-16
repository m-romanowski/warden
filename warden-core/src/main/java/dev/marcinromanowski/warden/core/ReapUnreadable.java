package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.util.List;

record ReapUnreadable(SandboxEndScanOutcome scan, List<Long> pids, Throwable cause) implements MacOsReapOutcome {

  ReapUnreadable {
    Preconditions.nonNull(scan, "scan");
    pids = List.copyOf(Preconditions.nonNull(pids, "pids"));
    Preconditions.nonNull(cause, "cause");
  }
}
