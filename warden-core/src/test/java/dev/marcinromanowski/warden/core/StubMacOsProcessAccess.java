package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

final class StubMacOsProcessAccess implements MacOsProcessAccess {
  static final UUID BOOT = UUID.fromString("00000000-0000-0000-0000-000000000001");
  MacOsProcessSnapshot current = new MacOsProcessSnapshot(500, 501, 2, 101, 80);
  UUID boot = BOOT;
  final List<Integer> signals = new ArrayList<>();
  final List<MacOsProcessSnapshot> signalIdentities = new ArrayList<>();
  final Map<Integer, List<MacOsProcessRead>> listedAhead = new LinkedHashMap<>();
  final Map<Integer, Integer> sandboxAnswers = new HashMap<>();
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
  boolean setuidOnStop;
  boolean currentWithoutSameUserCheck;
  long now;

  @Override
  public UUID bootSession() {
    return boot;
  }

  @Override
  public List<Integer> ownUserProcesses() {
    now += 1_000_000;
    return Stream.concat(listedAhead.keySet()
        .stream(), current == null ? Stream.empty() : Stream.of(current.pid()))
        .toList();
  }

  @Override
  public MacOsProcessRead read(int pid) {
    now += 1_000_000;
    List<MacOsProcessRead> answers = listedAhead.get(pid);
    if (answers != null) {
      return answers.size() > 1 ? answers.removeFirst() : answers.getFirst();
    }
    if (current == null) {
      return MacOsProcessRead.gone();
    }
    return currentWithoutSameUserCheck ? readWithoutSameUserCheck(current) : MacOsProcessRead.answered(current);
  }

  static MacOsProcessRead readWithoutSameUserCheck(MacOsProcessSnapshot identity) {
    return MacOsProcessRead.withoutSameUserCheck(identity,
        "Cannot read macOS process identity pid=" + identity.pid() + " bytes=0 errno=1");
  }

  @Override
  public int sandboxed(int pid) {
    sandboxQueries++;
    return sandboxAnswers.getOrDefault(pid, 1);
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
    if (setuidOnStop) {
      current = new MacOsProcessSnapshot(current.pid(), 0, current.state(), current.uniqueId(), current.version());
      currentWithoutSameUserCheck = true;
    }
  }

  private void state(int state) {
    current = new MacOsProcessSnapshot(current.pid(), current.uid(), state, current.uniqueId(), current.version());
  }
}
