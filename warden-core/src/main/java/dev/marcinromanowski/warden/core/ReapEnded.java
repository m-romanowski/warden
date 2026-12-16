package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.util.List;

record ReapEnded(SandboxEndScanOutcome scan, MacOsSessionReapResult counts) implements MacOsReapOutcome {

  ReapEnded {
    Preconditions.nonNull(scan, "scan");
    Preconditions.nonNull(counts, "counts");
  }

  @Override
  public List<Long> pids() {
    return List.of();
  }
}
