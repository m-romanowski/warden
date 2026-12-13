package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;

final class LaunchFailureScan {

  private static final long NONE = -1;

  private SandboxEndScanOutcome outcome = SandboxEndScanOutcome.notRun();

  void record(SandboxEndScanOutcome scanned) {
    outcome = scanned;
  }

  void judge(Throwable launchFailure, BwrapSession session, BackendExit outer, SessionEnd end, boolean confirmedBefore) {
    String sessionId = String.valueOf(session.root()
        .getFileName());
    long outerPid = outer == null ? NONE : outer.pid();
    if (end == null) {
      judgeWithoutAnInit(launchFailure, sessionId, outerPid);
      return;
    }
    boolean confirmed = end.initGone() && (outer == null || outer.ended());
    if (!confirmed) {
      SandboxEndUnconfirmedReason reason = end.initGone() ? SandboxEndUnconfirmedReason.OUTER_NOT_ENDED
          : SandboxEndUnconfirmedReason.INIT_NOT_ENDED;
      launchFailure.addSuppressed(new SandboxEndUnconfirmedException(sessionId, outerPid, end.initPid(), reason, outcome));
      return;
    }
    if (outcome.kind() == SandboxEndScanKind.CARRYING && !confirmedBefore) {
      outcome = BwrapSession.scanOf(session.scan(), sessionId);
    }
    if (outcome.kind() == SandboxEndScanKind.CARRYING) {
      launchFailure.addSuppressed(new SandboxEndUnconfirmedException(sessionId, outerPid, end.initPid(),
          SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT, outcome));
      return;
    }
    end.close(PidfdCloseReason.CONFIRMED);
  }

  private void judgeWithoutAnInit(Throwable launchFailure, String sessionId, long outerPid) {
    if (outcome.kind() == SandboxEndScanKind.CARRYING) {
      launchFailure.addSuppressed(new SandboxEndUnconfirmedException(sessionId, outerPid, NONE,
          SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT, outcome));
      return;
    }
    if (outcome.kind() == SandboxEndScanKind.UNREADABLE) {
      launchFailure.addSuppressed(new SandboxEndUnconfirmedException(sessionId, outerPid, NONE,
          SandboxEndUnconfirmedReason.NO_INIT_CAPTURED_AND_SCAN_REFUSED, outcome));
    }
  }
}
