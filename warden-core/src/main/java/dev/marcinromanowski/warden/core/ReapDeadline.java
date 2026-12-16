package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.util.List;

record ReapDeadline(SandboxEndScanOutcome scan, List<Long> pids) implements MacOsReapOutcome {

  ReapDeadline {
    Preconditions.nonNull(scan, "scan");
    pids = List.copyOf(Preconditions.nonNull(pids, "pids"));
  }
}
