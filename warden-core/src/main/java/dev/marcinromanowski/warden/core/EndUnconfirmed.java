package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import java.util.List;
import java.util.Optional;

record EndUnconfirmed(SandboxEndUnconfirmedReason reason, SandboxEndScanOutcome scan, List<Long> pids, Optional<Throwable> cause)
    implements EndProof {

  EndUnconfirmed {
    Preconditions.nonNull(reason, "reason");
    Preconditions.nonNull(scan, "scan");
    pids = List.copyOf(Preconditions.nonNull(pids, "pids"));
    Preconditions.nonNull(cause, "cause");
  }
}
