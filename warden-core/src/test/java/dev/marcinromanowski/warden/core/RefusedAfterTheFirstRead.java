package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntConsumer;

final class RefusedAfterTheFirstRead implements MacOsProcessAccess {
  static final String REFUSAL = "the exit read was refused after its first answer";
  private final MacOsProcessSnapshot first;
  private final IntConsumer delivery;
  private final AtomicBoolean answered = new AtomicBoolean();
  private final List<SentSignal> sent = new CopyOnWriteArrayList<>();

  RefusedAfterTheFirstRead(MacOsProcessSnapshot first, IntConsumer delivery) {
    this.first = first;
    this.delivery = delivery;
  }

  List<SentSignal> sent() {
    return sent;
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
  public MacOsProcessRead read(int pid) {
    return answered.compareAndSet(false, true) ? MacOsProcessRead.answered(first) : MacOsProcessRead.refused(REFUSAL);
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
  public int signal(MacOsProcessSnapshot identity, int signal) {
    sent.add(new SentSignal(identity, signal));
    delivery.accept(signal);
    return 0;
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    return List.of();
  }
}
