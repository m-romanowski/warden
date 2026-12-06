package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

final class StubMacOsProcessAccess implements MacOsProcessAccess {
  static final UUID BOOT = UUID.fromString("00000000-0000-0000-0000-000000000001");
  MacOsProcessSnapshot current = new MacOsProcessSnapshot(500, 501, 2, 101, 80);
  UUID boot = BOOT;
  final List<Integer> signals = new ArrayList<>();
  final List<MacOsProcessSnapshot> signalIdentities = new ArrayList<>();
  int sandboxQueries;
  int signatureQueries;
  int prefix = 64;
  int ignoredStops;
  int killError;
  int continueError;
  boolean replaceOnStop;
  boolean execOnQuery;
  boolean execOnStop;
  boolean failQueryWhenStopped;
  boolean dropSignatureOnStop;
  boolean childAfterKill;
  boolean interruptOnStop;
  boolean neverStop;
  long now;

  @Override
  public UUID bootSession() {
    return boot;
  }

  @Override
  public List<Integer> ownUserProcesses() {
    now += 1_000_000;
    return current == null ? List.of() : List.of(current.pid());
  }

  @Override
  public MacOsProcessSnapshot identity(int pid) {
    now += 1_000_000;
    return current;
  }

  @Override
  public int sandboxed(int pid) {
    sandboxQueries++;
    return 1;
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    signatureQueries++;
    if (failQueryWhenStopped && current.stopped()) {
      throw new IllegalStateException("inspection refused");
    }
    if (execOnQuery) {
      execOnQuery = false;
      current = new MacOsProcessSnapshot(current.pid(), current.uid(), current.state(), current.uniqueId(), current.version() + 1);
    }
    return prefix;
  }

  @Override
  public int signal(MacOsProcessSnapshot identity, int signal) {
    signals.add(signal);
    signalIdentities.add(identity);
    if (!identity.sameEpoch(current)) {
      return 3;
    }
    if (signal == 17) {
      stop();
      return 0;
    }
    if (signal == 19) {
      state(2);
      return continueError;
    }
    if (killError != 0) {
      return killError;
    }
    state(5);
    if (childAfterKill) {
      childAfterKill = false;
      current = new MacOsProcessSnapshot(501, 501, 2, 102, 81);
    }
    return 0;
  }

  private void stop() {
    if (interruptOnStop) {
      Thread.currentThread()
          .interrupt();
    }
    if (ignoredStops-- > 0 || neverStop) {
      return;
    }
    state(4);
    if (execOnStop) {
      execOnStop = false;
      current = new MacOsProcessSnapshot(current.pid(), current.uid(), 4, current.uniqueId(), current.version() + 1);
    }
    if (replaceOnStop) {
      current = new MacOsProcessSnapshot(current.pid(), current.uid(), 2, current.uniqueId() + 1, current.version() + 1);
      prefix = 0;
    }
    if (dropSignatureOnStop) {
      prefix = 0;
    }
  }

  private void state(int state) {
    current = new MacOsProcessSnapshot(current.pid(), current.uid(), state, current.uniqueId(), current.version());
  }
}
