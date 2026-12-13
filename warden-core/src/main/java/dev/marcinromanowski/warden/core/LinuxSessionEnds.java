package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxResource;
import java.lang.invoke.MethodHandles;
import java.lang.ref.Cleaner;
import java.util.List;

final class LinuxSessionEnds implements InitPidfds {

  private static final SessionEndsEstablishment ON_THIS_JVM = new SessionEndsEstablishment(
      () -> LinuxSessionEnds.class.getModule()
          .isNativeAccessEnabled(),
      FfmPidfdBinding::link
  );

  private final PidfdBinding binding;
  private final Cleaner cleaner;

  LinuxSessionEnds(PidfdBinding binding, Cleaner cleaner) {
    this.binding = binding;
    this.cleaner = cleaner;
  }

  static LinuxSessionEnds onThisJvm() {
    return ON_THIS_JVM.obtain();
  }

  static void preload() {
    MethodHandles.Lookup lookup = MethodHandles.lookup();
    for (Class<?> errorPath : List.of(PidfdRefusedException.class, Errno.class, SandboxEstablishmentException.class,
        ControlPlaneRelay.class, KillAnswer.class, KillKind.class, PollOutcome.class, PidfdCloseReason.class, LineSink.class,
        CloseDiagnostics.class, DiagnosticLine.class, BufferedLines.class, CollectedFailure.class, SandboxEndUnconfirmedException.class,
        SandboxEndUnconfirmedReason.class, SandboxEndScanOutcome.class, SandboxEndScanKind.class, ProcessTree.class,
        LaunchFailureScan.class, NamespaceInitCapture.class, ProcFile.class, ProcRead.class, SessionEnd.class, SessionProcess.class,
        NamespaceInit.class, CaptureWait.class, CaptureTiming.class, SampledClock.class, CaptureRefused.class, PollBackOff.class,
        SessionProcesses.class, ScanPause.class, CapturedStat.class, InitCandidate.class, GatedInitPidfd.class, BoundInitRead.class,
        TrampolineExit.class, ExitWait.class, ExitWaitOutcome.class, InterruptRecord.class, BwrapSandboxedProcess.class,
        UnboundedWait.class, SignalGate.class, ReleaseOnce.class, GracefulRequestThread.class, BeyondTheInit.class,
        PrivilegedOutcomeUnknownException.class, SandboxCleanupIncompleteException.class, SandboxResource.class,
        TaggedStep.class, BackendExit.class, ProcessBackendExit.class, BackendSignal.class, Preconditions.class)) {
      try {
        lookup.ensureInitialized(errorPath);
      } catch (IllegalAccessException unreachable) {
        throw new IllegalStateException("warden cannot preload its own class " + errorPath.getName(), unreachable);
      }
    }
  }

  PidfdBinding binding() {
    return binding;
  }

  @Override
  public InitPidfd open(long pid, LineSink diagnostics) {
    return PidfdState.open(binding, cleaner, pid, diagnostics);
  }
}
