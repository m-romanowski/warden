package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import java.time.Duration;
import java.util.Optional;

final class MembershipPayloadEnd implements MacOsPayloadEnd {

  private final MacOsSessionTarget target;
  private final Optional<Process> process;
  private final Optional<ManagedEmbeddedTerminal> terminal;
  private final SignalGate signals;
  private volatile EndConfirmed confirmed;

  MembershipPayloadEnd(MacOsSessionTarget target, Optional<Process> process, SignalGate signals) {
    this.target = Preconditions.nonNull(target, "target");
    this.process = Preconditions.nonNull(process, "process");
    this.signals = Preconditions.nonNull(signals, "signals");
    this.terminal = process.filter(MacOsSessionProcess.class::isInstance)
        .map(MacOsSessionProcess.class::cast)
        .flatMap(MacOsSessionProcess::embeddedTerminalControl);
  }

  @Override
  public void stop(StopMode mode, long deadlineNanos) {
    if (process.isEmpty()) {
      return;
    }
    Process started = process.orElseThrow();
    if (mode == StopMode.FORCED) {
      forced(started);
      return;
    }
    Duration grace = Duration.ofNanos(Math.max(0, deadlineNanos - System.nanoTime()));
    if (started instanceof MacOsSessionProcess) {
      LaunchCleanup.runEach(
          () -> terminal.ifPresent(ManagedEmbeddedTerminal::beforeClose),
          () -> {
            signals.killing();
            SessionProcessTermination.stop(started, grace);
          });
      return;
    }
    if (started.isAlive()) {
      ProcessTree.stop(started, grace, signals);
    }
  }

  @Override
  public EndProof forceEnd(long deadlineNanos) {
    EndConfirmed held = confirmed;
    if (held != null) {
      return held;
    }
    RuntimeException killFailure = null;
    if (process.isPresent()) {
      try {
        kill(process.orElseThrow());
      } catch (RuntimeException failed) {
        killFailure = failed;
      }
    }
    EndProof proof = confirm(deadlineNanos);
    if (killFailure == null) {
      return proof;
    }
    if (proof instanceof EndUnconfirmed unconfirmed) {
      RuntimeException failed = killFailure;
      return new EndUnconfirmed(unconfirmed.reason(), unconfirmed.scan(), unconfirmed.pids(), unconfirmed.cause()
          .or(() -> Optional.of(failed)));
    }
    throw killFailure;
  }

  @Override
  public EndProof confirm(long deadlineNanos) {
    EndConfirmed held = confirmed;
    if (held != null) {
      return held;
    }
    EndProof proof = switch (target.owner()
        .reapConfirmed(deadlineNanos)) {
      case ReapEnded ended -> new EndConfirmed(new ConfirmedTarget(target), ended.scan());
      case ReapUnreadable unreadable -> new EndUnconfirmed(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, unreadable.scan(),
          unreadable.pids(), Optional.of(unreadable.cause()));
      case ReapDeadline deadline -> new EndUnconfirmed(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, deadline.scan(),
          deadline.pids(), Optional.empty());
      case ReapSighted sighted -> new EndUnconfirmed(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, sighted.scan(),
          sighted.pids(), Optional.empty());
    };
    if (proof instanceof EndConfirmed ended) {
      confirmed = ended;
    }
    return proof;
  }

  @Override
  public boolean ended() {
    return process.map(started -> !started.isAlive())
        .orElse(confirmed != null);
  }

  private void forced(Process started) {
    kill(started);
    if (started instanceof MacOsSessionProcess) {
      SessionProcessTermination.stop(started, Duration.ZERO);
    }
  }

  private void kill(Process started) {
    signals.killing();
    if (started instanceof MacOsSessionProcess session) {
      LaunchCleanup.runEach(
          () -> session.signalGroup("-KILL"),
          () -> LaunchCleanup.runEach(session.payloadDescendants()
              .stream()
              .map(handle -> (Runnable) handle::destroyForcibly)
              .toArray(Runnable[]::new)),
          started::destroyForcibly);
      return;
    }
    ProcessTree.destroyTreeForcibly(started);
  }

  static final class ConfirmedTarget {

    private final MacOsSessionTarget target;

    private ConfirmedTarget(MacOsSessionTarget target) {
      this.target = target;
    }

    MacOsSessionTarget target() {
      return target;
    }
  }
}
