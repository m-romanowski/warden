package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;

final class CallScope {

  static final ScopedValue<CallScope> CURRENT = ScopedValue.newInstance();

  private final SessionOutbox outbox;
  private final Thread thread;
  private final List<Throwable> failures = new ArrayList<>();
  private final List<Throwable> unattended = new ArrayList<>();
  private final boolean leavesOthersWork;
  private boolean delivering;
  private boolean launchingClaimHeld;
  private boolean left;

  CallScope(SessionOutbox outbox, Thread thread) {
    this(outbox, thread, false);
  }

  CallScope(SessionOutbox outbox, Thread thread, boolean leavesOthersWork) {
    this.outbox = outbox;
    this.thread = thread;
    this.leavesOthersWork = leavesOthersWork;
  }

  static CallScope current() {
    return CURRENT.isBound() ? CURRENT.get() : null;
  }

  SessionOutbox outbox() {
    return outbox;
  }

  Thread thread() {
    return thread;
  }

  boolean delivering() {
    return delivering;
  }

  void delivering(boolean now) {
    delivering = now;
  }

  boolean leavesOthersWork() {
    return leavesOthersWork;
  }

  boolean left() {
    return left;
  }

  void leave() {
    left = true;
  }

  boolean launchingClaimHeld() {
    return launchingClaimHeld;
  }

  void launchingClaimHeld(boolean held) {
    launchingClaimHeld = held;
  }

  boolean of(SessionOutbox session) {
    return outbox == session && thread == Thread.currentThread();
  }

  void failed(Throwable failure) {
    failures.add(failure);
  }

  void failedUnattended(Throwable failure) {
    unattended.add(failure);
  }

  DeliveredFailures taken() {
    DeliveredFailures delivered = new DeliveredFailures(List.copyOf(failures), List.copyOf(unattended));
    failures.clear();
    unattended.clear();
    return delivered;
  }
}
