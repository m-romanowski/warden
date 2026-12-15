package dev.marcinromanowski.warden.core;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

final class ScriptedKernel implements MacOsProcessAccess {
  static final String SAME_USER_REFUSAL = "the scripted read was refused its same-user check";
  static final String READ_REFUSAL = "the scripted read was refused";
  private static final int NO_SUCH_PROCESS = 3;

  private final List<String> log = new CopyOnWriteArrayList<>();
  private final Map<Integer, Integer> refusedSignals = new HashMap<>();
  private final Deque<MacOsProcessRead> nextReads = new ArrayDeque<>();
  private final List<ProcessHandle> descendants = new CopyOnWriteArrayList<>();
  private MacOsProcessSnapshot live;
  private boolean sameUserRefused;
  private boolean readsRefused;
  private boolean imageBeforeNextSignal;
  private Integer endedBy;

  ScriptedKernel(MacOsProcessSnapshot launched) {
    live = launched;
  }

  synchronized void loadsAnotherImage() {
    live = new MacOsProcessSnapshot(live.pid(), live.uid(), live.state(), live.uniqueId(), live.version() + 1);
  }

  synchronized void loadsAnotherImageBeforeTheNextSignal() {
    imageBeforeNextSignal = true;
  }

  synchronized void loadsSetUidImage(int uid) {
    live = new MacOsProcessSnapshot(live.pid(), uid, live.state(), live.uniqueId(), live.version() + 1);
    sameUserRefused = true;
  }

  synchronized void reusedBy(long uniqueId) {
    live = new MacOsProcessSnapshot(live.pid(), live.uid(), live.state(), uniqueId, live.version() + 1);
  }

  synchronized void becomeZombie() {
    live = new MacOsProcessSnapshot(live.pid(), live.uid(), 5, live.uniqueId(), live.version());
  }

  synchronized void refuseReads() {
    readsRefused = true;
  }

  synchronized void nextReadAnswers(MacOsProcessRead read) {
    nextReads.add(read);
  }

  synchronized void refuse(int signal, int errno) {
    refusedSignals.put(signal, errno);
  }

  void hasDescendant(ProcessHandle descendant) {
    descendants.add(descendant);
  }

  synchronized Integer endedBy() {
    return endedBy;
  }

  List<String> log() {
    return List.copyOf(log);
  }

  long signals(int signal) {
    return log.stream()
        .filter(line -> line.startsWith("signal " + signal + " "))
        .count();
  }

  void clearLog() {
    log.clear();
  }

  @Override
  public UUID bootSession() {
    return StubMacOsProcessAccess.BOOT;
  }

  @Override
  public List<Integer> ownUserProcesses() {
    return List.of();
  }

  @Override
  public synchronized MacOsProcessRead read(int pid) {
    MacOsProcessRead read = answer();
    log.add("read " + (read.identity() == null ? read.refusal() == null ? "gone" : "refused"
        : read.identity()
            .uid() + "/" + read.identity()
            .uniqueId() + "/" + read.identity()
            .version()));
    return read;
  }

  private MacOsProcessRead answer() {
    if (!nextReads.isEmpty()) {
      return nextReads.removeFirst();
    }
    if (readsRefused) {
      return MacOsProcessRead.refused(READ_REFUSAL);
    }
    if (live == null) {
      return MacOsProcessRead.gone();
    }
    return sameUserRefused ? MacOsProcessRead.withoutSameUserCheck(live, SAME_USER_REFUSAL) : MacOsProcessRead.answered(live);
  }

  @Override
  public int sandboxed(int pid) {
    throw new IllegalStateException("the exit read inspects no sandbox");
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    throw new IllegalStateException("the exit read inspects no profile");
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    log.add("descendants of " + pid);
    return List.copyOf(descendants);
  }

  @Override
  public synchronized int signal(MacOsProcessSnapshot identity, int signal) {
    if (imageBeforeNextSignal) {
      imageBeforeNextSignal = false;
      loadsAnotherImage();
    }
    int result = delivered(identity, signal);
    log.add("signal " + signal + " to " + identity.uniqueId() + "/" + identity.version() + " returned " + result);
    return result;
  }

  private int delivered(MacOsProcessSnapshot identity, int signal) {
    if (refusedSignals.containsKey(signal)) {
      return refusedSignals.get(signal);
    }
    if (live == null || identity.pid() != live.pid() || identity.version() != live.version()) {
      return NO_SUCH_PROCESS;
    }
    if (!live.zombie()) {
      endedBy = signal;
      live = null;
    }
    return 0;
  }
}
