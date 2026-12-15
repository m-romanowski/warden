package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

final class SessionOutbox {

  static final int LINE_LENGTH = 4096;
  private static final String CUT = "...";

  private final Consumer<String> consumer;
  private final OutboxSeams seams;
  private final long stallNanos;
  private final ArrayDeque<OutboxLine> queue = new ArrayDeque<>();
  private final Map<LineClass, Integer> undelivered = new EnumMap<>(LineClass.class);
  private final Map<LineClass, OutboxLine> placeholders = new EnumMap<>(LineClass.class);
  private final Set<CallScope> open = new LinkedHashSet<>();
  private final Map<Thread, ArrayDeque<OutboxLine>> inFlight = new HashMap<>();
  private final List<OutboxLine> unfinished = new ArrayList<>();
  private final ArrayDeque<Thread> waiters = new ArrayDeque<>();
  private Thread holder;
  private long next;
  private Thread drainer;
  private boolean torndown;
  private boolean ended;

  SessionOutbox(Consumer<String> consumer, Duration stall, OutboxSeams seams) {
    this.consumer = Preconditions.nonNull(consumer, "consumer");
    this.stallNanos = Preconditions.nonNull(stall, "stall")
        .toNanos();
    this.seams = Preconditions.nonNull(seams, "seams");
  }

  static SessionOutbox over(Consumer<String> consumer, SandboxTimeouts timeouts) {
    return new SessionOutbox(consumer, timeouts.diagnosticsStall(), OutboxSeams.SYSTEM);
  }

  static SessionOutbox handedOver(Consumer<String> consumer, SandboxTimeouts timeouts) {
    SessionOutbox outbox = over(consumer, timeouts);
    outbox.handOver();
    return outbox;
  }

  Consumer<String> sink(LineClass lineClass) {
    Preconditions.nonNull(lineClass, "lineClass");
    return text -> append(lineClass, text);
  }

  ProxySinks proxySinks() {
    return new ProxySinks(sink(LineClass.PAYLOAD), sink(LineClass.EVENT));
  }

  GuardSinks guardSinks() {
    return new GuardSinks(sink(LineClass.EVENT), sink(LineClass.REPEATING));
  }

  void append(LineClass lineClass, String text) {
    String line = cut(String.valueOf(text));
    boolean defect;
    synchronized (this) {
      CallScope working = workingScopeOfThisThread();
      defect = ended && working == null;
      if (!defect) {
        queueOrDrop(lineClass, line, lineClass == LineClass.EVENT ? working : null);
        notifyAll();
      }
    }
    if (defect) {
      seams.defects()
          .accept(new IllegalStateException("warden appended a diagnostics line after its session's delivery ended: " + line));
    }
  }

  StartedSlot startedSlot() {
    CallScope launch = CallScope.current();
    if (launch == null || !launch.of(this)) {
      throw new IllegalStateException("a started slot belongs to the launch scope of its own session");
    }
    return new StartedSlot(this, launch);
  }

  synchronized OutboxLine reserve(CallScope launch) {
    OutboxLine slot = new OutboxLine(next++, LineClass.EVENT, null, launch, OutboxLineKind.SLOT);
    queue.addLast(slot);
    notifyAll();
    return slot;
  }

  synchronized void fill(OutboxLine slot, String text) {
    slot.text = cut(text);
    notifyAll();
  }

  void signalCall(Runnable work) {
    hostCall(work, true);
  }

  void hostCall(Runnable work) {
    hostCall(work, false);
  }

  private void hostCall(Runnable work, boolean leavesOthersWork) {
    CallScope scope = opened(leavesOthersWork);
    Throwable thrown = null;
    try {
      ScopedValue.where(CallScope.CURRENT, scope)
          .run(work);
    } catch (Throwable failure) {
      thrown = failure;
    }
    DeliveredFailures delivered = ScopedValue.where(CallScope.CURRENT, scope)
        .call(() -> deliverAt(scope));
    closed(scope);
    Throwable primary = delivered.primaryOver(thrown);
    handOverUnattended(delivered.unattended(), primary);
    LaunchCleanup.throwIfPresent(primary);
  }

  <T> T launch(Function<CallScope, T> body) {
    CallScope enclosing = CallScope.current();
    if (enclosing != null && enclosing.thread() == Thread.currentThread() && enclosing.delivering()
        && enclosing.launchingClaimHeld()) {
      throw new IllegalStateException("warden cannot launch from a diagnostics line of a launch that still holds its claim");
    }
    CallScope scope = opened(false);
    try {
      return ScopedValue.where(CallScope.CURRENT, scope)
          .call(() -> body.apply(scope));
    } finally {
      closed(scope);
    }
  }

  <T> T within(CallScope scope, Supplier<T> work) {
    return ScopedValue.where(CallScope.CURRENT, scope)
        .call(work::get);
  }

  void whileDelivering(CallScope scope, Runnable step) {
    synchronized (this) {
      scope.delivering(true);
    }
    try {
      step.run();
    } finally {
      synchronized (this) {
        scope.delivering(false);
      }
    }
  }

  private CallScope opened(boolean leavesOthersWork) {
    CallScope enclosing = CallScope.current();
    synchronized (this) {
      if (enclosing != null && enclosing.of(this) && open.contains(enclosing) && !enclosing.delivering()) {
        throw new IllegalStateException("warden cannot run a call on this session from inside one of its own calls on "
            + Thread.currentThread()
                .getName());
      }
      CallScope scope = new CallScope(this, Thread.currentThread(), leavesOthersWork);
      open.add(scope);
      return scope;
    }
  }

  private synchronized void closed(CallScope scope) {
    open.remove(scope);
    notifyAll();
  }

  DeliveredFailures deliverAt(CallScope scope) {
    long horizon;
    synchronized (this) {
      scope.delivering(true);
      horizon = next;
    }
    boolean interrupted = false;
    try {
      while (true) {
        OutboxLine claimed;
        synchronized (this) {
          claimed = claimFor(scope, horizon);
        }
        if (claimed == null) {
          break;
        }
        interrupted |= Thread.interrupted();
        call(claimed, scope);
      }
    } finally {
      synchronized (this) {
        scope.delivering(false);
        Thread me = Thread.currentThread();
        if (holder == me && !inCall(me)) {
          holder = null;
        }
        notifyAll();
      }
      if (interrupted | Thread.interrupted()) {
        Thread.currentThread()
            .interrupt();
      }
    }
    synchronized (this) {
      return scope.taken();
    }
  }

  void handOverUnattended(List<Throwable> unattended, Throwable primary) {
    if (unattended.isEmpty()) {
      return;
    }
    if (primary instanceof SandboxEndUnconfirmedException unconfirmed) {
      unattended.forEach(failure -> LaunchCleanup.suppressOnto(unconfirmed, failure));
      return;
    }
    Throwable first = unattended.getFirst();
    unattended.subList(1, unattended.size())
        .forEach(failure -> LaunchCleanup.suppressOnto(first, failure));
    try {
      seams.failureThreads()
          .apply(() -> LaunchCleanup.throwIfPresent(first))
          .start();
    } catch (Throwable unstarted) {
      UnattendedDiagnostics.handToThread(() -> LaunchCleanup.throwIfPresent(first));
    }
  }

  void handOver() {
    Thread started;
    synchronized (this) {
      if (drainer != null || ended) {
        return;
      }
      started = seams.drainers()
          .apply(new SessionDrainer(this));
      drainer = started;
    }
    started.start();
  }

  synchronized void torndown() {
    torndown = true;
    if (drainer == null) {
      ended = queue.isEmpty();
    }
    notifyAll();
  }

  private void queueOrDrop(LineClass lineClass, String line, CallScope attended) {
    if (undelivered.getOrDefault(lineClass, 0) >= lineClass.bound()) {
      drop(lineClass, attended);
      return;
    }
    undelivered.merge(lineClass, 1, Integer::sum);
    queue.addLast(new OutboxLine(next++, lineClass, line, attended, OutboxLineKind.TEXT));
  }

  synchronized void endedWithoutDrainer() {
    if (drainer == null) {
      torndown = true;
      ended = true;
      notifyAll();
    }
  }

  boolean awaitDrained(Duration limit) throws InterruptedException {
    long deadline = System.nanoTime() + limit.toNanos();
    synchronized (this) {
      while (!ended) {
        long left = deadline - System.nanoTime();
        if (left <= 0) {
          return false;
        }
        TimeUnit.NANOSECONDS.timedWait(this, left);
      }
      return true;
    }
  }

  synchronized void nudge() {
    notifyAll();
  }

  synchronized boolean drained() {
    return ended;
  }

  private CallScope workingScopeOfThisThread() {
    CallScope scope = CallScope.current();
    if (scope != null && scope.of(this) && open.contains(scope) && !scope.delivering()) {
      return scope;
    }
    return null;
  }

  private void drop(LineClass lineClass, CallScope attended) {
    OutboxLine placeholder = placeholders.get(lineClass);
    if (placeholder == null) {
      placeholder = new OutboxLine(next++, lineClass, null, attended, OutboxLineKind.PLACEHOLDER);
      placeholders.put(lineClass, placeholder);
      queue.addLast(placeholder);
    }
    placeholder.dropped++;
  }

  private OutboxLine claimFor(CallScope scope, long horizon) {
    Thread me = Thread.currentThread();
    boolean interrupted = false;
    try {
      while (true) {
        long now = seams.clock()
            .nanoTime();
        OutboxLine head = queue.peekFirst();
        boolean pastTheHorizon = head == null || head.seq >= horizon || scope.left();
        OutboxLine elsewhere = pastTheHorizon ? inFlightElsewhere(scope, me) : null;
        if (pastTheHorizon && elsewhere == null) {
          return null;
        }
        if (pastTheHorizon) {
          interrupted |= awaitOrAbandon(elsewhere, now);
          continue;
        }
        CallScope owner = head.attendance;
        boolean ownerAttends = owner != null && owner.thread() != me && open.contains(owner) && !stalled(owner.thread(), now);
        boolean mayHold = mayHold(me, head, now);
        if (!mayHold && leavesHere(scope, me, head, ownerAttends)) {
          continue;
        }
        if (!mayHold) {
          waitInLine(me);
          interrupted |= await(nextDeadline(head));
          continue;
        }
        waiters.remove(me);
        holder = me;
        boolean unfilled = head.slot() && head.text == null;
        if (unfilled && leavesHere(scope, me, head, ownerAttends)) {
          continue;
        }
        if (unfilled) {
          interrupted |= await(OutboxClock.NO_DEADLINE);
          continue;
        }
        if (ownerAttends) {
          holder = null;
          notifyAll();
        }
        if (ownerAttends && leavesHere(scope, me, head, ownerAttends)) {
          continue;
        }
        if (ownerAttends) {
          waitInLine(me);
          interrupted |= await(nextDeadline(head));
          continue;
        }
        return claimed(head, me, now);
      }
    } finally {
      waiters.remove(me);
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private boolean leavesHere(CallScope scope, Thread me, OutboxLine head, boolean ownerAttends) {
    if (!scope.leavesOthersWork() || !waitsOnOthersWork(me, head, ownerAttends)) {
      return false;
    }
    scope.leave();
    if (holder == me) {
      holder = null;
    }
    waiters.remove(me);
    for (OutboxLine queued : queue) {
      if (queued.attendance == scope) {
        queued.attendance = null;
      }
    }
    notifyAll();
    return true;
  }

  private boolean waitsOnOthersWork(Thread me, OutboxLine head, boolean ownerAttends) {
    if (head.slot() && head.text == null || holder != null && holder != me && inCall(holder)) {
      return true;
    }
    return ownerAttends && (inCall(head.attendance.thread()) || !head.attendance.delivering());
  }

  private boolean mayHold(Thread me, OutboxLine head, long now) {
    if (holder == me) {
      return true;
    }
    if (holder != null) {
      return stalled(holder, now) && firstWaiter(me);
    }
    CallScope owner = head.attendance;
    if (owner != null && open.contains(owner) && !stalled(owner.thread(), now)) {
      return owner.thread() == me;
    }
    return firstWaiter(me);
  }

  private boolean firstWaiter(Thread me) {
    Thread first = waiters.peekFirst();
    return first == null || first == me;
  }

  private OutboxLine claimed(OutboxLine head, Thread me, long now) {
    queue.pollFirst();
    if (head.kind == OutboxLineKind.PLACEHOLDER) {
      head.text = head.lineClass.droppedHere(head.dropped);
      placeholders.remove(head.lineClass, head);
    } else if (head.kind == OutboxLineKind.TEXT) {
      undelivered.merge(head.lineClass, -1, Integer::sum);
    }
    head.deliverer = me;
    head.started = now;
    inFlight.computeIfAbsent(me, _ -> new ArrayDeque<>())
        .addLast(head);
    unfinished.add(head);
    notifyAll();
    return head;
  }

  private boolean awaitOrAbandon(OutboxLine elsewhere, long now) {
    if (now - elsewhere.started >= stallNanos) {
      elsewhere.attendance = null;
      return false;
    }
    return await(elsewhere.started + stallNanos);
  }

  private void waitInLine(Thread me) {
    if (!waiters.contains(me)) {
      waiters.addLast(me);
    }
  }

  private void call(OutboxLine line, CallScope delivering) {
    seams.claimed()
        .accept(line.text);
    Throwable failure = null;
    try {
      consumer.accept(line.text);
    } catch (Throwable thrown) {
      failure = thrown;
    }
    synchronized (this) {
      finished(line);
      route(line, failure, delivering);
      notifyAll();
    }
    seams.returned()
        .accept(line.text);
  }

  private static void route(OutboxLine line, Throwable failure, CallScope delivering) {
    if (failure == null) {
      return;
    }
    if (line.attendance != null) {
      line.attendance.failed(failure);
    } else if (delivering != null) {
      delivering.failedUnattended(failure);
    } else {
      line.unattendedFailure = failure;
    }
  }

  private void finished(OutboxLine line) {
    Thread me = Thread.currentThread();
    ArrayDeque<OutboxLine> calls = inFlight.get(me);
    calls.removeLastOccurrence(line);
    if (calls.isEmpty()) {
      inFlight.remove(me);
    }
    unfinished.remove(line);
  }

  private OutboxLine inFlightElsewhere(CallScope scope, Thread me) {
    for (OutboxLine line : unfinished) {
      if (line.attendance == scope && line.deliverer != me) {
        return line;
      }
    }
    return null;
  }

  private boolean inCall(Thread thread) {
    ArrayDeque<OutboxLine> calls = inFlight.get(thread);
    return calls != null && !calls.isEmpty();
  }

  private boolean stalled(Thread thread, long now) {
    ArrayDeque<OutboxLine> calls = inFlight.get(thread);
    return calls != null && !calls.isEmpty() && now - calls.peekLast().started >= stallNanos;
  }

  private long nextDeadline(OutboxLine head) {
    long deadline = OutboxClock.NO_DEADLINE;
    if (holder != null && inCall(holder)) {
      deadline = Math.min(deadline, inFlight.get(holder)
          .peekLast().started + stallNanos);
    }
    CallScope owner = head.attendance;
    if (owner != null && inCall(owner.thread())) {
      deadline = Math.min(deadline, inFlight.get(owner.thread())
          .peekLast().started + stallNanos);
    }
    return deadline;
  }

  private boolean await(long deadline) {
    try {
      seams.clock()
          .await(this, deadline);
      return false;
    } catch (InterruptedException _) {
      return true;
    }
  }

  OutboxLine nextForTheDrainer() {
    Thread me = Thread.currentThread();
    synchronized (this) {
      while (true) {
        long now = seams.clock()
            .nanoTime();
        OutboxLine head = queue.peekFirst();
        if (torndown && head == null && unfinished.isEmpty() && open.isEmpty()) {
          ended = true;
          releaseTheToken(me);
          notifyAll();
          return null;
        }
        if (!open.isEmpty() || head == null || head.slot() && head.text == null) {
          releaseTheToken(me);
          waiters.remove(me);
          await(OutboxClock.NO_DEADLINE);
          continue;
        }
        if (holder != me && (holder != null ? !(stalled(holder, now) && firstWaiter(me)) : !firstWaiter(me))) {
          waitInLine(me);
          await(nextDeadline(head));
          continue;
        }
        waiters.remove(me);
        holder = me;
        head.attendance = null;
        return claimed(head, me, now);
      }
    }
  }

  private void releaseTheToken(Thread me) {
    if (holder != me) {
      return;
    }
    holder = null;
    notifyAll();
  }

  void deliverFromTheDrainer(OutboxLine claimed) {
    Thread.interrupted();
    call(claimed, null);
    Throwable failure;
    synchronized (this) {
      failure = claimed.unattendedFailure;
      claimed.unattendedFailure = null;
      if (failure != null && holder == Thread.currentThread()) {
        holder = null;
        notifyAll();
      }
    }
    if (failure != null) {
      UnattendedDiagnostics.handToThread(() -> LaunchCleanup.throwIfPresent(failure));
    }
  }

  private static String cut(String text) {
    if (text.length() <= LINE_LENGTH) {
      return text;
    }
    return text.substring(0, LINE_LENGTH - CUT.length()) + CUT;
  }
}
