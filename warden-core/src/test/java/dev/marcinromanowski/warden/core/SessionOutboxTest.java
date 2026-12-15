package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.OutboxRig.D;
import static dev.marcinromanowski.warden.core.OutboxRig.awaitParked;
import static dev.marcinromanowski.warden.core.OutboxRig.joined;
import static dev.marcinromanowski.warden.core.OutboxRig.started;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

class SessionOutboxTest {

  private final OutboxRig rig = new OutboxRig();
  private final SessionOutbox outbox = rig.outbox;

  @Test
  void eventLinesSurviveFullPayloadClass() {
    outbox.hostCall(() -> {
      join(started("proxy", () -> IntStream.range(0, LineClass.PAYLOAD.bound() + 5)
          .forEach(i -> outbox.append(LineClass.PAYLOAD, "exchange " + i))));
      join(started("guard", () -> List.of("decision", "outcome", "after the destroy")
          .forEach(rig::event)));
      rig.event("proxy stopped");
    });

    assertThat(rig.delivered())
        .hasSize(LineClass.PAYLOAD.bound() + 5)
        .containsSubsequence("exchange 0", "exchange 999", LineClass.PAYLOAD.droppedHere(5), "decision", "outcome",
            "after the destroy", "proxy stopped");
  }

  @Test
  void eventLinesSurviveFullPayloadClassWithNoScopeOpen() throws InterruptedException {
    CountDownLatch entered = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    rig.holdOn("first", entered, release);
    outbox.handOver();
    rig.event("first");
    OutboxRig.await(entered);

    IntStream.range(0, LineClass.PAYLOAD.bound() + 5)
        .forEach(i -> outbox.append(LineClass.PAYLOAD, "exchange " + i));
    List.of("decision", "outcome", "after the destroy")
        .forEach(rig::event);
    release.countDown();
    outbox.torndown();

    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactlyElementsOf(expectedAfter("first"));
  }

  @Test
  void anIdleOutboxDropsNothingAfterManyDeliveredLines() {
    int lines = 3 * LineClass.PAYLOAD.bound();

    IntStream.range(0, lines)
        .forEach(i -> outbox.hostCall(() -> outbox.append(LineClass.PAYLOAD, "exchange " + i)));

    assertThat(rig.delivered())
        .hasSize(lines)
        .doesNotContain(LineClass.PAYLOAD.droppedHere(1));
  }

  @Test
  void deliversEveryClassInSequenceOrderAcrossThreadsAndScopes() throws InterruptedException {
    CountDownLatch firstWorked = new CountDownLatch(1);
    CountDownLatch firstDelivers = new CountDownLatch(1);
    CountDownLatch secondWorked = new CountDownLatch(1);
    CountDownLatch secondDelivers = new CountDownLatch(1);
    final Thread x = started("x", () -> outbox.hostCall(() -> {
      rig.event("x1");
      firstWorked.countDown();
      OutboxRig.await(firstDelivers);
      rig.event("x2");
    }));
    OutboxRig.await(firstWorked);
    join(started("guard", () -> rig.event("g1")));
    final Thread y = started("y", () -> outbox.hostCall(() -> {
      rig.event("y1");
      secondWorked.countDown();
      OutboxRig.await(secondDelivers);
    }));
    OutboxRig.await(secondWorked);
    join(started("proxy", () -> outbox.append(LineClass.PAYLOAD, "p1")));
    secondDelivers.countDown();
    awaitParked(y);
    firstDelivers.countDown();

    assertThat(joined(x) && joined(y))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactly("x1", "g1", "y1", "p1", "x2");
  }

  @Test
  void callsAreSerialUnlessOneStallsForD() throws InterruptedException {
    CountDownLatch inA1 = new CountDownLatch(1);
    CountDownLatch releaseA1 = new CountDownLatch(1);
    CountDownLatch inB1 = new CountDownLatch(1);
    CountDownLatch releaseB1 = new CountDownLatch(1);
    CountDownLatch secondWorked = new CountDownLatch(1);
    CountDownLatch firstAppended = new CountDownLatch(1);
    rig.holdOn("a1", inA1, releaseA1);
    rig.holdOn("b1", inB1, releaseB1);
    final Thread t = started("t", () -> outbox.hostCall(() -> {
      rig.event("a1");
      firstAppended.countDown();
      OutboxRig.await(secondWorked);
      rig.event("a2");
    }));
    Thread u = started("u", () -> outbox.hostCall(() -> {
      OutboxRig.await(firstAppended);
      rig.event("b1");
      secondWorked.countDown();
    }));
    OutboxRig.await(inA1);
    awaitParked(u);
    assertThat(rig.delivered())
        .containsExactly("a1");

    rig.clock.advance(D);
    OutboxRig.await(inB1);
    releaseA1.countDown();
    awaitParked(t);
    List<String> whileTheNewHolderIsInItsCall = List.copyOf(rig.calls);
    releaseB1.countDown();

    assertThat(joined(t) && joined(u))
        .isTrue();
    assertThat(whileTheNewHolderIsInItsCall)
        .containsExactly("enter a1 on t", "enter b1 on u", "exit a1");
    assertThat(rig.calls)
        .containsExactly("enter a1 on t", "enter b1 on u", "exit a1", "exit b1", "enter a2 on t", "exit a2");
  }

  @Test
  void noClaimComesBetweenClaimAndItsCall() throws InterruptedException {
    CountDownLatch claimedN = new CountDownLatch(1);
    CountDownLatch enterN = new CountDownLatch(1);
    CountDownLatch nextAppended = new CountDownLatch(1);
    rig.onClaim.put("n", () -> {
      claimedN.countDown();
      OutboxRig.await(enterN);
    });
    final Thread holder = started("holder", () -> outbox.hostCall(() -> rig.event("n")));
    OutboxRig.await(claimedN);
    Thread second = started("second", () -> outbox.hostCall(() -> {
      outbox.append(LineClass.PAYLOAD, "n+1");
      nextAppended.countDown();
    }));
    OutboxRig.await(nextAppended);
    awaitParked(second);
    enterN.countDown();

    assertThat(joined(holder) && joined(second))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactly("n", "n+1");
  }

  @Test
  void failureOfOneScopesLineDeliveredByAnotherScopeIsThrownByItsOwnCaller() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused a1");
    CountDownLatch inA0 = new CountDownLatch(1);
    CountDownLatch releaseA0 = new CountDownLatch(1);
    rig.holdOn("a0", inA0, releaseA0);
    rig.failOn("a1", refused);
    AtomicReference<Throwable> firstThrew = new AtomicReference<>();
    AtomicReference<Throwable> secondThrew = new AtomicReference<>();
    final Thread a = started("a", () -> firstThrew.set(catchThrowable(() -> outbox.hostCall(() -> {
      rig.event("a0");
      rig.event("a1");
    }))));
    OutboxRig.await(inA0);
    Thread b = started("b", () -> secondThrew.set(catchThrowable(() -> outbox.hostCall(() -> rig.event("b1")))));
    awaitParked(b);
    rig.clock.advance(D);
    assertThat(joined(b))
        .isTrue();
    releaseA0.countDown();

    assertThat(joined(a))
        .isTrue();
    assertThat(rig.calls)
        .contains("enter a1 on b");
    assertThat(firstThrew.get())
        .isSameAs(refused);
    assertThat(secondThrew.get())
        .isNull();
  }

  @Test
  void lineInFlightOnAnotherThreadIsThrownWhenItReturnsBeforeSecondStall() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused a1");
    ResidualThreads residual = residual(refused, outbox::hostCall);

    residual.releaseFirst.countDown();
    assertThat(joined(residual.first) && joined(residual.second))
        .isTrue();

    assertThat(residual.firstThrew.get())
        .isSameAs(refused);
    assertThat(rig.unattended)
        .isEmpty();
  }

  @Test
  void lineInFlightOnAnotherThreadIsAbandonedOnlyAfterSecondStall() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused a1");
    ResidualThreads residual = residual(refused, outbox::hostCall);

    rig.clock.advance(D);
    assertThat(joined(residual.first))
        .isTrue();
    assertThat(residual.firstThrew.get())
        .isNull();
    residual.releaseFirst.countDown();

    assertThat(joined(residual.second))
        .isTrue();
    awaitUnattended();
    assertThat(rig.unattended)
        .containsExactly(refused);
    assertThat(residual.secondThrew.get())
        .isNull();
  }

  @Test
  void hostCallOnAnotherSessionFromDeliveryGetsItsOwnScope() {
    OutboxRig other = new OutboxRig();
    IllegalStateException refusedOther = new IllegalStateException("the other consumer refused o1");
    other.failOn("o1", refusedOther);
    other.failOn("o2", refusedOther);
    List<Throwable> fromTheOther = new ArrayList<>();
    rig.onLine.put("a1", () -> fromTheOther.add(catchThrowable(() -> other.outbox.hostCall(() -> other.event("o1")))));

    outbox.hostCall(() -> {
      fromTheOther.add(catchThrowable(() -> other.outbox.hostCall(() -> other.event("o2"))));
      rig.event("a1");
    });

    assertThat(fromTheOther)
        .containsExactly(refusedOther, refusedOther);
  }

  @Test
  void forkedThreadInheritingBindingOpensItsOwnScope() {
    IllegalStateException refused = new IllegalStateException("the consumer refused f1");
    rig.failOn("f1", refused);
    AtomicReference<Throwable> forkThrew = new AtomicReference<>();

    outbox.hostCall(() -> {
      CallScope parent = CallScope.current();
      join(started("fork", () -> forkThrew.set(catchThrowable(() -> outbox.within(parent, () -> {
        outbox.hostCall(() -> rig.event("f1"));
        return null;
      })))));
    });

    assertThat(forkThrew.get())
        .isSameAs(refused);
  }

  @Test
  void hostCallFromInsideItsOwnWorkOnTheSameThreadIsRefused() {
    AtomicReference<Throwable> nested = new AtomicReference<>();

    outbox.hostCall(() -> nested.set(catchThrowable(() -> outbox.hostCall(() -> {}))));

    assertThat(nested.get())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("warden cannot run a call on this session from inside one of its own calls");
  }

  @Test
  void hostCallFromItsOwnDeliveryOpensItsOwnScope() {
    IllegalStateException refused = new IllegalStateException("the consumer refused n1");
    rig.failOn("n1", refused);
    AtomicReference<Throwable> nested = new AtomicReference<>();
    rig.onLine.put("a1", () -> nested.set(catchThrowable(() -> outbox.hostCall(() -> rig.event("n1")))));

    outbox.hostCall(() -> rig.event("a1"));

    assertThat(nested.get())
        .isSameAs(refused);
  }

  @Test
  void synchronizedServiceWithSynchronizedSinkDoesNotDeadlock() throws InterruptedException {
    Object service = new Object();
    CountDownLatch c1Appended = new CountDownLatch(1);
    CountDownLatch secondWaits = new CountDownLatch(1);
    rig.onLine.put("c1", () -> {
      synchronized (service) {
        rig.calls.add("service taken");
      }
    });
    final Thread a = started("a", () -> {
      synchronized (service) {
        outbox.hostCall(() -> {
          rig.event("c1");
          c1Appended.countDown();
          OutboxRig.await(secondWaits);
        });
      }
    });
    OutboxRig.await(c1Appended);
    Thread b = started("b", () -> outbox.hostCall(() -> {}));
    awaitParked(b);
    secondWaits.countDown();

    assertThat(joined(a) && joined(b))
        .isTrue();
    assertThat(rig.calls)
        .containsExactly("enter c1 on a", "service taken", "exit c1");
  }

  @Test
  void ownerHandsLineBackBothWays() throws InterruptedException {
    CountDownLatch firstWorked = new CountDownLatch(1);
    CountDownLatch secondWorked = new CountDownLatch(1);
    CountDownLatch firstDelivers = new CountDownLatch(1);
    CountDownLatch secondAppends = new CountDownLatch(1);
    final Thread a = started("a", () -> outbox.hostCall(() -> {
      rig.event("a1");
      firstWorked.countDown();
      OutboxRig.await(secondWorked);
      rig.event("a2");
      secondAppends.countDown();
      OutboxRig.await(firstDelivers);
    }));
    OutboxRig.await(firstWorked);
    Thread b = started("b", () -> outbox.hostCall(() -> {
      rig.event("b1");
      secondWorked.countDown();
      OutboxRig.await(secondAppends);
      rig.event("b2");
    }));
    awaitParked(b);
    firstDelivers.countDown();

    assertThat(joined(a) && joined(b))
        .isTrue();
    assertThat(rig.calls.stream()
        .filter(call -> call.startsWith("enter")))
        .containsExactly("enter a1 on a", "enter b1 on b", "enter a2 on a", "enter b2 on b");
  }

  @Test
  void ownersWorkBeyondStallKeepsItsLine() throws InterruptedException {
    CountDownLatch firstWorked = new CountDownLatch(1);
    CountDownLatch firstDelivers = new CountDownLatch(1);
    final Thread a = started("a", () -> outbox.hostCall(() -> {
      rig.event("a1");
      firstWorked.countDown();
      OutboxRig.await(firstDelivers);
    }));
    OutboxRig.await(firstWorked);
    Thread b = started("b", () -> outbox.hostCall(() -> {}));
    awaitParked(b);

    int waits = rig.clock.waits();
    rig.clock.advance(D.multipliedBy(2));
    rig.clock.awaitWaitsAbove(waits);
    assertThat(rig.calls)
        .isEmpty();
    firstDelivers.countDown();

    assertThat(joined(a) && joined(b))
        .isTrue();
    assertThat(rig.calls)
        .containsExactly("enter a1 on a", "exit a1");
  }

  @Test
  void sinkOnTheOwnersEarlierLineJoinsCallThatNeedsItsLaterLine() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused c1");
    rig.failOn("c1", refused);
    AtomicReference<Thread> x = new AtomicReference<>();
    CountDownLatch firstStarted = new CountDownLatch(1);
    rig.onLine.put("c0", () -> {
      x.set(started("x", () -> outbox.hostCall(() -> rig.event("x1"))));
      firstStarted.countDown();
      join(x.get());
    });
    AtomicReference<Throwable> firstThrew = new AtomicReference<>();
    final Thread a = started("a", () -> firstThrew.set(catchThrowable(() -> outbox.hostCall(() -> {
      rig.event("c0");
      rig.event("c1");
    }))));
    OutboxRig.await(firstStarted);
    awaitParked(x.get());

    rig.clock.advance(D);

    assertThat(joined(a))
        .isTrue();
    assertThat(rig.calls.stream()
        .filter(call -> call.startsWith("enter")))
        .containsExactly("enter c0 on a", "enter c1 on x", "enter x1 on x");
    assertThat(firstThrew.get())
        .isSameAs(refused);
  }

  @Test
  void slowSynchronizedSinkPastStallReturnsAfterSecondStall() throws InterruptedException {
    Object service = new Object();
    IllegalStateException refused = new IllegalStateException("the consumer refused c1");
    CountDownLatch inC0 = new CountDownLatch(1);
    CountDownLatch releaseC0 = new CountDownLatch(1);
    CountDownLatch c1Entered = new CountDownLatch(1);
    rig.holdOn("c0", inC0, releaseC0);
    rig.onLine.put("c1", () -> {
      c1Entered.countDown();
      synchronized (service) {
        throw refused;
      }
    });
    final Thread a = started("a", () -> {
      synchronized (service) {
        outbox.hostCall(() -> {
          rig.event("c0");
          rig.event("c1");
        });
      }
    });
    OutboxRig.await(inC0);
    Thread b = started("b", () -> outbox.hostCall(() -> {}));
    awaitParked(b);
    rig.clock.advance(D);
    OutboxRig.await(c1Entered);
    releaseC0.countDown();
    awaitParked(a);

    rig.clock.advance(D);

    assertThat(joined(a) && joined(b))
        .isTrue();
    awaitUnattended();
    assertThat(rig.unattended)
        .containsExactly(refused);
  }

  @Test
  void tenTimesThePayloadBoundKeepsOneBoundAndOnePlaceholder() throws InterruptedException {
    CountDownLatch entered = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    rig.holdOn("exchange 0", entered, release);
    outbox.handOver();
    outbox.append(LineClass.PAYLOAD, "exchange 0");
    OutboxRig.await(entered);
    int appended = 10 * LineClass.PAYLOAD.bound();

    IntStream.range(1, appended)
        .forEach(i -> outbox.append(LineClass.PAYLOAD, "exchange " + i));
    release.countDown();
    outbox.torndown();

    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.delivered())
        .hasSize(LineClass.PAYLOAD.bound() + 2)
        .endsWith("exchange " + LineClass.PAYLOAD.bound(), LineClass.PAYLOAD.droppedHere(appended - 1 - LineClass.PAYLOAD.bound()));
  }

  @Test
  void namesTheLinesDroppedAtTheCapPerClassAtTheDropsPosition() {
    outbox.hostCall(() -> {
      IntStream.range(0, LineClass.REPEATING.bound() + 2)
          .forEach(i -> outbox.append(LineClass.REPEATING, "no answer " + i));
      rig.event("decision");
      outbox.append(LineClass.REPEATING, "no answer late");
    });

    assertThat(rig.delivered()
        .subList(LineClass.REPEATING.bound(), LineClass.REPEATING.bound() + 2))
        .containsExactly(LineClass.REPEATING.droppedHere(3), "decision");
  }

  @Test
  void returnsTheFailureOfTheLineNamingTheClaimantsOwnDroppedLines() {
    String placeholder = LineClass.EVENT.droppedHere(3);
    IllegalStateException refused = new IllegalStateException("the consumer refused the placeholder");
    rig.failOn(placeholder, refused);

    assertThatThrownBy(() -> outbox.hostCall(() -> IntStream.range(0, LineClass.EVENT.bound() + 3)
        .forEach(i -> rig.event("line " + i))))
        .isSameAs(refused);
  }

  @Test
  void lineLongerThanTheBoundIsCut() {
    outbox.hostCall(() -> rig.event("x".repeat(SessionOutbox.LINE_LENGTH + 10)));

    assertThat(rig.delivered()
        .getFirst())
        .hasSize(SessionOutbox.LINE_LENGTH)
        .endsWith("x...");
  }

  @Test
  void buffersProxyThreadsLineDuringCallAndDeliversItOnTheCallingThread() {
    String caller = Thread.currentThread()
        .getName();
    outbox.hostCall(() -> {
      rig.event("the call's line");
      join(started("proxy", () -> outbox.append(LineClass.PAYLOAD, "closed-at-accept=3")));
      assertThat(rig.calls)
          .isEmpty();
    });

    assertThat(rig.calls)
        .containsExactly("enter the call's line on " + caller, "exit the call's line", "enter closed-at-accept=3 on " + caller,
            "exit closed-at-accept=3");
  }

  @Test
  void returnsTheConsumersFailuresFromTheCallFirstAsPrimary() {
    IllegalStateException first = new IllegalStateException("first");
    IllegalStateException second = new IllegalStateException("second");
    rig.failOn("one", first);
    rig.failOn("two", second);

    Throwable thrown = catchThrowable(() -> outbox.hostCall(() -> {
      rig.event("one");
      rig.event("two");
    }));

    assertThat(thrown)
        .isSameAs(first);
    assertThat(thrown.getSuppressed())
        .containsExactly(second);
  }

  @Test
  void consumerFailuresAreSuppressedOntoTheWorksThrowableWithTheFirstErrorPrimary() {
    IllegalStateException workFailed = new IllegalStateException("the work failed");
    StubError consumerError = new StubError();
    rig.onLine.put("one", () -> {
      throw consumerError;
    });

    Throwable thrown = catchThrowable(() -> outbox.hostCall(() -> {
      rig.event("one");
      throw workFailed;
    }));

    assertThat(thrown)
        .isSameAs(consumerError);
    assertThat(thrown.getSuppressed())
        .containsExactly(workFailed);
  }

  @Test
  void handsTheFailureOfLineAnotherThreadProducedDuringCallToFailureThread() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused the proxy line");
    rig.failOn("proxy line", refused);

    outbox.hostCall(() -> join(started("proxy", () -> outbox.append(LineClass.PAYLOAD, "proxy line"))));

    awaitUnattended();
    assertThat(rig.unattended)
        .containsExactly(refused);
  }

  @Test
  void unattendedFailuresAreSuppressedOntoAnUnconfirmedEndAndStartNoThread() {
    IllegalStateException refused = new IllegalStateException("the consumer refused the proxy line");
    SandboxEndUnconfirmedException unconfirmed = unconfirmed();
    rig.failOn("proxy line", refused);

    Throwable thrown = catchThrowable(() -> outbox.hostCall(() -> {
      join(started("proxy", () -> outbox.append(LineClass.PAYLOAD, "proxy line")));
      throw unconfirmed;
    }));

    assertThat(thrown)
        .isSameAs(unconfirmed);
    assertThat(thrown.getSuppressed())
        .containsExactly(refused);
    assertThat(rig.unattended)
        .isEmpty();
  }

  @Test
  void consumerThatThrowsAnUnconfirmedEndOnTheCallsOwnLineGetsTheUnattendedFailureSuppressedOntoItAndStartsNoThread() {
    IllegalStateException refused = new IllegalStateException("the consumer refused the proxy line");
    SandboxEndUnconfirmedException consumers = unconfirmed();
    rig.failOn("proxy line", refused);
    rig.failOn("close line", consumers);

    Throwable thrown = catchThrowable(() -> outbox.hostCall(() -> {
      join(started("proxy", () -> outbox.append(LineClass.PAYLOAD, "proxy line")));
      rig.event("close line");
    }));

    assertThat(thrown)
        .isSameAs(consumers);
    assertThat(thrown.getSuppressed())
        .containsExactly(refused);
    assertThat(rig.failureThreads)
        .isEmpty();
  }

  @Test
  void wardenThreadsLineWithNoScopeOpenReachesTheDrainer() throws InterruptedException {
    outbox.handOver();

    join(started("guard poll", () -> rig.event("no answer")));
    outbox.torndown();

    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.calls)
        .containsExactly("enter no answer on drainer", "exit no answer");
  }

  @Test
  void payloadTriggeredGuardActOpensNoScopeAndOneDrainerServesTheSession() throws InterruptedException {
    outbox.handOver();

    for (int batch = 0; batch < 3; batch++) {
      int each = batch;
      join(started("guard", () -> rig.event("act " + each)));
      awaitParked(rig.drainers.getFirst());
    }
    outbox.torndown();

    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.drainers)
        .hasSize(1);
    assertThat(rig.delivered())
        .containsExactly("act 0", "act 1", "act 2");
  }

  @Test
  void drainerPausesWhileHostScopeIsOpen() throws InterruptedException {
    CountDownLatch working = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(1);
    outbox.handOver();
    final Thread close = started("close", () -> outbox.hostCall(() -> {
      working.countDown();
      OutboxRig.await(done);
    }));
    OutboxRig.await(working);
    awaitParked(rig.drainers.getFirst());
    int waits = rig.clock.waits();

    join(started("guard", () -> rig.event("guard line")));
    rig.clock.awaitWaitsAbove(waits);
    assertThat(rig.calls)
        .isEmpty();
    done.countDown();

    assertThat(joined(close))
        .isTrue();
    assertThat(rig.calls)
        .containsExactly("enter guard line on close", "exit guard line");
  }

  @Test
  void drainerEndsAfterHookRunsTheTeardownAndDeliversWhatAnUnconfirmedCloseLeft() throws InterruptedException {
    outbox.handOver();
    catchThrowable(() -> outbox.hostCall(() -> {
      throw unconfirmed();
    }));
    Thread drainer = rig.drainers.getFirst();
    awaitParked(drainer);
    assertThat(drainer.isAlive())
        .isTrue();

    join(started("hook", () -> {
      rig.event("hook released the session");
      outbox.torndown();
    }));

    assertThat(joined(drainer))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactly("hook released the session");
  }

  @Test
  void sinkThatJoinsCloseOnAnotherThreadFromDestroyLineGetsTheClosesFailure() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused the close's line");
    rig.failOn("close line", refused);
    List<Throwable> closeThrew = new CopyOnWriteArrayList<>();
    List<Thread> closes = new CopyOnWriteArrayList<>();
    CountDownLatch closeStarted = new CountDownLatch(1);
    rig.onLine.put("cleanup", () -> {
      Thread close = started("close", () -> closeThrew.add(catchThrowable(() -> outbox.hostCall(() -> rig.event("close line")))));
      closes.add(close);
      closeStarted.countDown();
      try {
        close.join();
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    });

    final Thread destroy = started("destroy", () -> outbox.hostCall(() -> rig.event("cleanup")));
    OutboxRig.await(closeStarted);
    awaitParked(closes.getFirst());
    rig.clock.advance(D);

    assertThat(joined(destroy))
        .isTrue();
    assertThat(closeThrew)
        .containsExactly(refused);
    assertThat(rig.calls)
        .containsExactly("enter cleanup on destroy", "enter close line on close", "exit close line", "exit cleanup");
  }

  @Test
  void drainerSinkThatCallsDestroyForciblyGetsOnlyItsOwnFailure() throws InterruptedException {
    IllegalStateException guardLineRefused = new IllegalStateException("the consumer refused the guard line");
    IllegalStateException cleanupRefused = new IllegalStateException("the consumer refused the cleanup line");
    rig.failOn("cleanup", cleanupRefused);
    List<Throwable> destroyThrew = new CopyOnWriteArrayList<>();
    rig.onLine.put("guard line", () -> {
      destroyThrew.add(catchThrowable(() -> outbox.hostCall(() -> rig.event("cleanup"))));
      throw guardLineRefused;
    });
    outbox.handOver();

    join(started("guard", () -> rig.event("guard line")));
    awaitParked(rig.drainers.getFirst());
    outbox.torndown();

    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(destroyThrew)
        .containsExactly(cleanupRefused);
    assertThat(rig.drainerHandled)
        .containsExactly(guardLineRefused);
    assertThat(rig.unattended)
        .isEmpty();
  }

  @Test
  void destroyBehindHolderInsideConsumerCallReturnsAndItsLineArrivesAfterThatCall() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused the cleanup line");
    rig.failOn("cleanup", refused);
    CountDownLatch inBacklog = new CountDownLatch(1);
    CountDownLatch backlogMayReturn = new CountDownLatch(1);
    rig.holdOn("backlog", inBacklog, backlogMayReturn);
    outbox.handOver();
    join(started("guard", () -> rig.event("backlog")));
    OutboxRig.await(inBacklog);

    AtomicReference<Throwable> destroyThrew = new AtomicReference<>();
    Thread destroy = started("destroy", () -> destroyThrew.set(catchThrowable(() -> outbox.signalCall(() -> rig.event("cleanup")))));
    boolean returnedDuringTheCall = joined(destroy);
    backlogMayReturn.countDown();
    outbox.torndown();

    assertThat(returnedDuringTheCall)
        .isTrue();
    assertThat(destroyThrew.get())
        .isNull();
    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactly("backlog", "cleanup");
    assertThat(rig.drainerHandled)
        .containsExactly(refused);
  }

  @Test
  void destroyWaitsThroughTheHoldersStepBetweenTwoLinesAndLeavesOnceItsNextCallBegins() throws InterruptedException {
    CountDownLatch betweenTheLines = new CountDownLatch(1);
    CountDownLatch holderMayGoOn = new CountDownLatch(1);
    CountDownLatch inSecond = new CountDownLatch(1);
    CountDownLatch secondMayReturn = new CountDownLatch(1);
    rig.onReturn.put("first", () -> {
      betweenTheLines.countDown();
      OutboxRig.await(holderMayGoOn);
    });
    rig.holdOn("second", inSecond, secondMayReturn);
    final Thread close = started("close", () -> outbox.hostCall(() -> {
      rig.event("first");
      rig.event("second");
    }));
    OutboxRig.await(betweenTheLines);

    int waits = rig.clock.waits();
    Thread destroy = started("destroy", () -> outbox.signalCall(() -> rig.event("cleanup")));
    rig.clock.awaitWaitsAboveOrTheEndOf(waits, destroy);
    final boolean waitedThroughTheStep = destroy.isAlive();
    holderMayGoOn.countDown();
    OutboxRig.await(inSecond);
    boolean returnedDuringTheNextCall = joined(destroy);
    secondMayReturn.countDown();

    assertThat(waitedThroughTheStep)
        .isTrue();
    assertThat(returnedDuringTheNextCall)
        .isTrue();
    assertThat(joined(close))
        .isTrue();
    assertThat(rig.delivered())
        .containsExactly("first", "second");
  }

  @Test
  void destroysOwnLineInFlightOnAnotherThreadIsThrownWhenItReturnsBeforeSecondStall() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused a1");
    ResidualThreads residual = residual(refused, outbox::signalCall);

    residual.releaseFirst.countDown();
    assertThat(joined(residual.first) && joined(residual.second))
        .isTrue();

    assertThat(residual.firstThrew.get())
        .isSameAs(refused);
    assertThat(rig.unattended)
        .isEmpty();
  }

  @Test
  void destroysOwnLineInFlightOnAnotherThreadIsAbandonedOnlyAfterSecondStall() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused a1");
    ResidualThreads residual = residual(refused, outbox::signalCall);

    rig.clock.advance(D);
    assertThat(joined(residual.first))
        .isTrue();
    assertThat(residual.firstThrew.get())
        .isNull();
    residual.releaseFirst.countDown();

    assertThat(joined(residual.second))
        .isTrue();
    awaitUnattended();
    assertThat(rig.unattended)
        .containsExactly(refused);
  }

  @Test
  void failureOnLineDestroyLeftGoesToTheFailureThreadOfTheCallThatDeliversItAndNotOntoItsEstablishmentFailure()
      throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused the cleanup line");
    final SandboxEstablishmentException closeFailed = new SandboxEstablishmentException("the macOS close failed");
    rig.failOn("cleanup", refused);
    CountDownLatch inBacklog = new CountDownLatch(1);
    CountDownLatch backlogMayReturn = new CountDownLatch(1);
    rig.holdOn("backlog", inBacklog, backlogMayReturn);
    Thread holder = started("holder", () -> outbox.hostCall(() -> rig.event("backlog")));
    OutboxRig.await(inBacklog);
    AtomicReference<Throwable> destroyThrew = new AtomicReference<>();
    Thread destroy = started("destroy", () -> destroyThrew.set(catchThrowable(() -> outbox.signalCall(() -> rig.event("cleanup")))));
    final boolean returnedDuringTheCall = joined(destroy);
    backlogMayReturn.countDown();
    final boolean holderReturned = joined(holder);

    Throwable thrown = catchThrowable(() -> outbox.hostCall(() -> {
      throw closeFailed;
    }));

    assertThat(returnedDuringTheCall && holderReturned)
        .isTrue();
    assertThat(destroyThrew.get())
        .isNull();
    assertThat(thrown)
        .isSameAs(closeFailed);
    assertThat(thrown.getSuppressed())
        .isEmpty();
    awaitUnattended();
    assertThat(rig.unattended)
        .containsExactly(refused);
    assertThat(rig.delivered())
        .containsExactly("backlog", "cleanup");
  }

  @Test
  void failureOnLineDestroyLeftReachesTheDefaultUncaughtExceptionHandlerFromTheSessionsDeliveryThread()
      throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused the cleanup line");
    CountDownLatch inBacklog = new CountDownLatch(1);
    CountDownLatch backlogMayReturn = new CountDownLatch(1);
    List<String> handled = new CopyOnWriteArrayList<>();
    CountDownLatch reached = new CountDownLatch(1);
    final List<LiveThread> threadsBefore = WardenThreads.live();
    SessionOutbox system = SessionOutbox.handedOver(line -> {
      if (line.equals("backlog")) {
        inBacklog.countDown();
        OutboxRig.await(backlogMayReturn);
      } else if (line.equals("cleanup")) {
        throw refused;
      }
    }, SandboxTimeouts.defaults());
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> {
      handled.add(thread.getName() + ": " + failure.getMessage());
      reached.countDown();
    });
    try {
      AtomicReference<Throwable> holderThrew = new AtomicReference<>();
      Thread holder = started("holder", () -> holderThrew.set(catchThrowable(() -> system.hostCall(() -> system.append(
          LineClass.EVENT, "backlog")))));
      OutboxRig.await(inBacklog);
      AtomicReference<Throwable> destroyThrew = new AtomicReference<>();
      Thread destroy = started("destroy", () -> destroyThrew.set(catchThrowable(() -> system.signalCall(() -> system.append(
          LineClass.EVENT, "cleanup")))));
      final boolean returnedDuringTheCall = joined(destroy);
      backlogMayReturn.countDown();
      final boolean holderReturned = joined(holder);

      boolean handedToTheHandler = reached.await(OutboxRig.DEADLOCK.toSeconds(), TimeUnit.SECONDS);

      assertThat(returnedDuringTheCall && holderReturned && handedToTheHandler)
          .isTrue();
      assertThat(destroyThrew.get())
          .isNull();
      assertThat(holderThrew.get())
          .isNull();
      assertThat(handled)
          .containsExactly("warden-session-diagnostics: the consumer refused the cleanup line");
    } finally {
      system.torndown();
      Thread.setDefaultUncaughtExceptionHandler(before);
    }
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (WardenThreads.since(threadsBefore)
        .contains("warden-session-diagnostics") && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    assertThat(WardenThreads.since(threadsBefore))
        .doesNotContain("warden-session-diagnostics");
  }

  @Test
  void drainerHandlerThatClosesOnAnotherThreadReturns() throws InterruptedException {
    IllegalStateException refused = new IllegalStateException("the consumer refused the guard line");
    rig.failOn("guard line", refused);
    List<Throwable> closeThrew = new ArrayList<>();
    rig.drainerHandler = failure -> {
      rig.drainerHandled.add(failure);
      join(started("close", () -> closeThrew.add(catchThrowable(() -> outbox.hostCall(() -> rig.event("cleanup"))))));
    };
    outbox.handOver();

    join(started("guard", () -> rig.event("guard line")));
    awaitParked(rig.drainers.getFirst());
    outbox.torndown();

    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();
    assertThat(rig.drainerHandled)
        .containsExactly(refused);
    assertThat(closeThrew)
        .containsExactly((Throwable) null);
    assertThat(rig.delivered())
        .containsExactly("guard line", "cleanup");
  }

  @Test
  void deliveryClearsTheInterruptAndRestoresIt() {
    List<Boolean> interruptedInTheCall = new ArrayList<>();
    rig.onLine.put("one", () -> interruptedInTheCall.add(Thread.currentThread()
        .isInterrupted()));

    outbox.hostCall(() -> {
      rig.event("one");
      Thread.currentThread()
          .interrupt();
    });

    assertThat(interruptedInTheCall)
        .containsExactly(false);
    assertThat(Thread.interrupted())
        .isTrue();
  }

  @Test
  void anUnreservedSlotLeavesNothingBehind() {
    outbox.launch(scope -> {
      outbox.startedSlot()
          .fill(7);
      rig.event("launch failed");
      return outbox.deliverAt(scope);
    });

    assertThat(rig.delivered())
        .containsExactly("launch failed");
  }

  @Test
  void startedLineFailureIsAttendedToTheLaunchWhicheverThreadReservedIt() {
    IllegalStateException refused = new IllegalStateException("the consumer refused the started line");
    rig.failOn("sandboxed process started pid=42", refused);

    DeliveredFailures delivered = outbox.launch(scope -> {
      StartedSlot slot = outbox.startedSlot();
      join(started("monitor reader", () -> slot.reserve(42)));
      slot.fill(42);
      return outbox.deliverAt(scope);
    });

    assertThat(delivered.attended())
        .containsExactly(refused);
  }

  @Test
  void launchFromLaunchSinkThatStillHoldsItsClaimIsRefused() {
    AtomicReference<Throwable> nested = new AtomicReference<>();
    OutboxRig other = new OutboxRig();
    rig.onLine.put("proxy started", () -> nested.set(catchThrowable(() -> other.outbox.launch(_ -> null))));

    outbox.launch(scope -> {
      rig.event("proxy started");
      scope.launchingClaimHeld(true);
      try {
        return outbox.deliverAt(scope);
      } finally {
        scope.launchingClaimHeld(false);
      }
    });

    assertThat(nested.get())
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("warden cannot launch from a diagnostics line of a launch that still holds its claim");
  }

  @Test
  void appendAfterTheDrainerEndedIsWardenDefect() throws InterruptedException {
    outbox.handOver();
    outbox.torndown();
    assertThat(joined(rig.drainers.getFirst()))
        .isTrue();

    rig.event("too late");

    assertThat(rig.defects)
        .singleElement()
        .satisfies(defect -> assertThat(defect)
            .hasMessage("warden appended a diagnostics line after its session's delivery ended: too late"));
    assertThat(rig.calls)
        .isEmpty();
  }

  private ResidualThreads residual(IllegalStateException refused, Consumer<Runnable> firstCall) throws InterruptedException {
    ResidualThreads residual = new ResidualThreads();
    CountDownLatch inA0 = new CountDownLatch(1);
    CountDownLatch releaseA0 = new CountDownLatch(1);
    CountDownLatch inA1 = new CountDownLatch(1);
    rig.holdOn("a0", inA0, releaseA0);
    rig.onLine.put("a1", () -> {
      inA1.countDown();
      OutboxRig.await(residual.releaseFirst);
      throw refused;
    });
    residual.first = started("a", () -> residual.firstThrew.set(catchThrowable(() -> firstCall.accept(() -> {
      rig.event("a0");
      rig.event("a1");
    }))));
    OutboxRig.await(inA0);
    residual.second = started("b", () -> residual.secondThrew.set(catchThrowable(() -> outbox.hostCall(() -> {}))));
    awaitParked(residual.second);
    rig.clock.advance(D);
    OutboxRig.await(inA1);
    releaseA0.countDown();
    awaitParked(residual.first);
    return residual;
  }

  private static SandboxEndUnconfirmedException unconfirmed() {
    return new SandboxEndUnconfirmedException("session", 1, 2, SandboxEndUnconfirmedReason.INIT_NOT_ENDED,
        SandboxEndScanOutcome.unreadable("unreadable"));
  }

  private void awaitUnattended() throws InterruptedException {
    long deadline = System.nanoTime() + OutboxRig.DEADLOCK.toNanos();
    while (rig.unattended.isEmpty() && System.nanoTime() < deadline) {
      Thread.sleep(1);
    }
  }

  private static List<String> expectedAfter(String first) {
    List<String> expected = new ArrayList<>(List.of(first));
    IntStream.range(0, LineClass.PAYLOAD.bound())
        .forEach(i -> expected.add("exchange " + i));
    expected.add(LineClass.PAYLOAD.droppedHere(5));
    expected.addAll(List.of("decision", "outcome", "after the destroy"));
    return expected;
  }

  private static void join(Thread thread) {
    try {
      if (!joined(thread)) {
        throw new IllegalStateException(thread.getName() + " never returned");
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  @Test
  void thousandOpenSessionsHoldFewPlatformThreads() throws InterruptedException {
    int sessions = 1000;
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    final int before = threads.getThreadCount();
    CountDownLatch delivered = new CountDownLatch(sessions);
    List<SessionOutbox> open = IntStream.range(0, sessions)
        .mapToObj(_ -> SessionOutbox.handedOver(_ -> delivered.countDown(), SandboxTimeouts.defaults()))
        .toList();
    open.forEach(session -> session.append(LineClass.PAYLOAD, "line"));
    assertThat(delivered.await(OutboxRig.DEADLOCK.toMillis(), TimeUnit.MILLISECONDS))
        .isTrue();

    int whileOpen = threads.getThreadCount();
    open.forEach(SessionOutbox::torndown);
    List<Boolean> drained = new ArrayList<>();
    for (SessionOutbox session : open) {
      drained.add(session.awaitDrained(OutboxRig.DEADLOCK));
    }

    assertThat(whileOpen - before)
        .isLessThan(64);
    assertThat(drained)
        .containsOnly(true);
  }

}
