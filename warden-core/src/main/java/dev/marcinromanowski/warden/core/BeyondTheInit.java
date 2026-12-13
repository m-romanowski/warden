package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

final class BeyondTheInit {

  static final long FIRST_LISTING_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(10);
  static final long LONGEST_LISTING_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(160);
  static final long FOLLOW_UP_DELAY_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

  private final BackendExit process;
  private final List<ProcessHandle> reached;
  private final Predicate<ProcessHandle> namespaceInit;
  private final ProcessView view;
  private final LongSupplier clock;
  private final SignalGate gate;
  private boolean listedOnlyTheInit = true;
  private long interval = FIRST_LISTING_INTERVAL_NANOS;
  private long nextListingAt;
  private long termTick;
  private OptionalLong termPid = OptionalLong.empty();
  private long tickBeforeTheTerm;
  private OptionalLong pidBeforeTheTerm = OptionalLong.empty();
  private ProcessHandle knownInit;
  private long followUpAt;
  private boolean followedUp;
  private volatile Throwable listingFailure;
  private volatile Throwable askFailure;

  BeyondTheInit(Process process, List<ProcessHandle> reached, Predicate<ProcessHandle> namespaceInit, ProcessView view) {
    this(process, reached, namespaceInit, view, System::nanoTime, new SignalGate());
  }

  BeyondTheInit(
      Process process,
      List<ProcessHandle> reached,
      Predicate<ProcessHandle> namespaceInit,
      ProcessView view,
      LongSupplier clock
  ) {
    this(process, reached, namespaceInit, view, clock, new SignalGate());
  }

  BeyondTheInit(
      Process process,
      List<ProcessHandle> reached,
      Predicate<ProcessHandle> namespaceInit,
      ProcessView view,
      LongSupplier clock,
      SignalGate gate
  ) {
    this(BackendExit.of(process), reached, namespaceInit, view, clock, gate);
  }

  BeyondTheInit(
      BackendExit process,
      List<ProcessHandle> reached,
      Predicate<ProcessHandle> namespaceInit,
      ProcessView view,
      LongSupplier clock,
      SignalGate gate
  ) {
    this.gate = gate;
    this.clock = clock;
    this.process = process;
    this.reached = reached;
    this.namespaceInit = namespaceInit;
    this.view = view;
  }

  void firstListingAsked() {
    long now = clock.getAsLong();
    nextListingAt = now + interval;
    reached.stream()
        .filter(namespaceInit)
        .findFirst()
        .ifPresent(init -> knownInit = init);
    if (reached.stream()
        .allMatch(namespaceInit)) {
      return;
    }
    termAsked(now);
  }

  void askOnceListed() {
    if (process.ended()) {
      return;
    }
    long now = clock.getAsLong();
    if (listedOnlyTheInit) {
      listAgainWhenDue(now);
      return;
    }
    if (!followedUp && now - followUpAt >= 0) {
      followedUp = true;
      askWhatStartedBeforeTheTerm(now);
    }
  }

  private void listAgainWhenDue(long now) {
    if (now - nextListingAt < 0) {
      return;
    }
    interval = Math.min(interval * 2, LONGEST_LISTING_INTERVAL_NANOS);
    nextListingAt = now + interval;
    if (knownInitHasNoChild()) {
      return;
    }
    List<ProcessHandle> beyond = listedBeyondTheInit();
    if (beyond == null || beyond.isEmpty()) {
      return;
    }
    listingFailure = null;
    reached.addAll(beyond);
    listedBeforeTheTerm(beyond);
    ask(beyond);
    termAsked(clock.getAsLong());
  }

  void listedBeforeTheTerm(List<ProcessHandle> asked) {
    view.asking(asked);
    pidBeforeTheTerm = view.lastPid();
    tickBeforeTheTerm = view.now();
  }

  private void termAsked(long now) {
    listedOnlyTheInit = false;
    termPid = pidBeforeTheTerm;
    termTick = tickBeforeTheTerm;
    followUpAt = now + FOLLOW_UP_DELAY_NANOS;
  }

  private boolean forkedBeforeTheTerm(ProcessHandle handle, boolean pidsWrapped) {
    OptionalLong start = view.startOf(handle);
    if (start.isEmpty()) {
      return false;
    }
    if (termPid.isPresent() && !pidsWrapped) {
      return handle.pid() <= termPid.getAsLong() && start.getAsLong() <= termTick;
    }
    return start.getAsLong() < termTick;
  }

  private void askWhatStartedBeforeTheTerm(long now) {
    List<ProcessHandle> beyond = listedBeyondTheInit();
    if (beyond == null) {
      followedUp = false;
      followUpAt = now + interval;
      interval = Math.min(interval * 2, LONGEST_LISTING_INTERVAL_NANOS);
      return;
    }
    if (!beyond.isEmpty()) {
      listingFailure = null;
    }
    boolean pidsWrapped = pidsWrappedSinceTheTerm();
    List<ProcessHandle> missed = beyond.stream()
        .filter(handle -> !reached.contains(handle))
        .filter(handle -> forkedBeforeTheTerm(handle, pidsWrapped))
        .toList();
    reached.addAll(missed);
    ask(missed);
  }

  private boolean pidsWrappedSinceTheTerm() {
    OptionalLong now = view.lastPid();
    return termPid.isPresent() && now.isPresent() && now.getAsLong() < termPid.getAsLong();
  }

  private boolean knownInitHasNoChild() {
    return knownInit != null && view.childrenOf(knownInit)
        .filter(List::isEmpty)
        .isPresent();
  }

  private List<ProcessHandle> listedBeyondTheInit() {
    try {
      List<ProcessHandle> listed = process.descendants()
          .toList();
      listed.stream()
          .filter(namespaceInit)
          .findFirst()
          .ifPresent(init -> knownInit = init);
      return listed.stream()
          .filter(namespaceInit.negate())
          .toList();
    } catch (RuntimeException failure) {
      listingFailed(failure);
      return null;
    }
  }

  private void ask(List<ProcessHandle> handles) {
    try {
      LaunchCleanup.runEach(handles.stream()
          .map(handle -> (Runnable) () -> gate.term(() -> {
            if (handle.destroy()) {
              view.termSent(handle);
            }
          }))
          .toArray(Runnable[]::new));
    } catch (RuntimeException failure) {
      askFailure = LaunchCleanup.carried(askFailure, failure);
    }
  }

  void termSent(ProcessHandle handle) {
    view.termSent(handle);
  }

  void term(Runnable signal) {
    gate.term(signal);
  }

  void killing() {
    gate.killing();
  }

  void termFailed(Throwable failure) {
    askFailure = LaunchCleanup.carried(askFailure, failure);
  }

  void listingFailed(RuntimeException failure) {
    if (listingFailure == null) {
      listingFailure = failure;
    }
  }

  BackendExit process() {
    return process;
  }

  List<ProcessHandle> reached() {
    return reached;
  }

  boolean followedUp() {
    return followedUp;
  }

  Throwable failure() {
    return LaunchCleanup.carried(listingFailure, askFailure);
  }
}
