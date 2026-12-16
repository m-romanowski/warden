package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;

final class EndConfirmed implements EndProof {

  private final MacOsSessionTarget target;
  private final SandboxEndScanOutcome scan;

  EndConfirmed(MembershipPayloadEnd.ConfirmedTarget confirmed, SandboxEndScanOutcome scan) {
    this.target = Preconditions.nonNull(confirmed, "confirmed")
        .target();
    this.scan = Preconditions.nonNull(scan, "scan");
  }

  MacOsSessionTarget target() {
    return target;
  }

  SandboxEndScanOutcome scan() {
    return scan;
  }
}
