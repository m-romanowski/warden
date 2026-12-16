package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

final class TestEndProofs {

  private static final long CONFIRM_NANOS = TimeUnit.MINUTES.toNanos(1);

  private TestEndProofs() {
  }

  static EndConfirmed confirmed(MacOsSessionTarget target) {
    MembershipPayloadEnd end = new MembershipPayloadEnd(target, Optional.empty(), new SignalGate());
    EndProof proof = end.confirm(System.nanoTime() + CONFIRM_NANOS);
    if (proof instanceof EndConfirmed confirmed) {
      return confirmed;
    }
    throw new IllegalStateException("the real payload end did not confirm the end of " + target.directory() + ": " + proof);
  }

  static MacOsSessionOwner rootless(Path parent) {
    return MacOsSessionOwner.create(LauncherSessionDirectory.create(parent, new StubDirectoryAcl())
        .path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new, SandboxTimeouts.defaults(), _ -> {});
  }

  static void closeHolds(Path parent, SessionHolds holds) {
    MacOsSessionOwner owner = rootless(parent);
    try {
      SessionHolds.close(confirmed(TestSessionTarget.holding(owner, holds)));
    } finally {
      TestSessions.release(owner);
    }
  }
}
