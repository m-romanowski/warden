package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.util.List;

record ReapSighted(SandboxEndScanOutcome scan, List<Long> pids) implements MacOsReapOutcome {

  ReapSighted {
    Preconditions.nonNull(scan, "scan");
    pids = List.copyOf(Preconditions.nonNull(pids, "pids"));
  }
}
