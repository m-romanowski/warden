package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class LaunchCleanupTest {

  @Test
  void cleanupFailureDuringFailedLaunchIsSuppressedOnTheLaunchFailure() {
    SandboxEstablishmentException launchFailure = new SandboxEstablishmentException("launch failed");
    SandboxEstablishmentException cleanupFailure = new SandboxEstablishmentException("unload refused");

    LaunchCleanup.releaseOnto(launchFailure, () -> {
      throw cleanupFailure;
    });

    assertThat(launchFailure)
        .hasSuppressedException(cleanupFailure);
  }

  @Test
  void cleanupThatSucceedsLeavesTheLaunchFailureAsItWas() {
    SandboxEstablishmentException launchFailure = new SandboxEstablishmentException("launch failed");
    boolean[] released = {false};

    LaunchCleanup.releaseOnto(launchFailure, () -> released[0] = true);

    assertThat(launchFailure)
        .hasNoSuppressedExceptions();
    assertThat(released[0])
        .isTrue();
  }

  @Test
  void errorFromCleanupStepIsSuppressedOnTheLaunchFailureRatherThanThrown() {
    SandboxEstablishmentException launchFailure = new SandboxEstablishmentException("launch failed");
    StubError cleanupFailure = new StubError();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.releaseOnto(launchFailure, () -> {
      throw cleanupFailure;
    }));

    assertThat(thrown)
        .isNull();
    assertThat(launchFailure)
        .hasSuppressedException(cleanupFailure);
  }

  @Test
  void everyCleanupStepRunsAfterAnEarlierOneFailedAndEachFailureIsSuppressedInOrder() {
    SandboxEstablishmentException launchFailure = new SandboxEstablishmentException("launch failed");
    IllegalStateException first = new IllegalStateException("relay");
    StubError second = new StubError();
    List<String> ran = new ArrayList<>();

    LaunchCleanup.releaseOnto(launchFailure, () -> {
      ran.add("relay");
      throw first;
    }, () -> {
      ran.add("proxy");
      throw second;
    }, () -> ran.add("session"));

    assertThat(ran)
        .containsExactly("relay", "proxy", "session");
    assertThat(launchFailure.getSuppressed())
        .containsExactly(first, second);
  }

  @Test
  void stepsThatRunEachThrowTheFirstFailureCarryingTheLaterOnesAfterEveryStepRan() {
    IllegalStateException first = new IllegalStateException("directory");
    StubError second = new StubError();
    List<String> ran = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      ran.add("directory");
      throw first;
    }, () -> {
      ran.add("lock");
      throw second;
    }, () -> ran.add("after")));

    assertThat(thrown)
        .isSameAs(first)
        .hasSuppressedException(second);
    assertThat(ran)
        .containsExactly("directory", "lock", "after");
  }

  @Test
  void stepsThatRunEachThrowAnErrorThatFailedFirst() {
    StubError first = new StubError();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      throw first;
    }, () -> {}));

    assertThat(thrown)
        .isSameAs(first);
  }

  @Test
  void releaseStepThrowingTheLaunchFailureItselfLetsEveryLaterStepRunAndSuppressesNothingOntoItself() {
    StubError launchFailure = new StubError();
    List<String> ran = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.releaseOnto(launchFailure, () -> {
      ran.add("first");
      throw launchFailure;
    }, () -> ran.add("second")));

    assertThat(thrown)
        .isNull();
    assertThat(ran)
        .containsExactly("first", "second");
    assertThat(launchFailure)
        .hasNoSuppressedExceptions();
  }

  @Test
  void stepsThrowingTheSameFailureRunEachAndThrowItOnceWithNothingSuppressedOntoItself() {
    StubError shared = new StubError();
    List<String> ran = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      ran.add("first");
      throw shared;
    }, () -> {
      ran.add("second");
      throw shared;
    }, () -> ran.add("third")));

    assertThat(thrown)
        .isSameAs(shared);
    assertThat(ran)
        .containsExactly("first", "second", "third");
    assertThat(shared)
        .hasNoSuppressedExceptions();
  }

  @Test
  void stepsThatRunEachGoOnPastCheckedFailureAndThrowItAsItself() {
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");
    List<String> ran = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      ran.add("first");
      checked.throwUndeclared();
    }, () -> ran.add("second")));

    assertThat(thrown)
        .isSameAs(checked);
    assertThat(ran)
        .containsExactly("first", "second");
  }

  @Test
  void oneInstanceMetTwiceBehindAnotherFailureIsCarriedOnce() {
    IllegalStateException first = new IllegalStateException("first");
    IllegalStateException repeated = new IllegalStateException("repeated");

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      throw first;
    }, () -> {
      throw repeated;
    }, () -> {
      throw repeated;
    }));

    assertThat(thrown)
        .isSameAs(first);
    assertThat(first.getSuppressed())
        .containsExactly(repeated);
  }

  @Test
  void instanceAlreadyCarriedDeeperAsSuppressedOrAsCauseIsNotCarriedAgain() {
    IllegalStateException deep = new IllegalStateException("deep");
    IllegalStateException cause = new IllegalStateException("cause");
    IllegalStateException middle = new IllegalStateException("middle", cause);
    middle.addSuppressed(deep);
    IllegalStateException carrier = new IllegalStateException("carrier");
    carrier.addSuppressed(middle);

    LaunchCleanup.suppressOnto(carrier, deep);
    LaunchCleanup.suppressOnto(carrier, cause);
    LaunchCleanup.suppressOnto(carrier, middle);

    assertThat(carrier.getSuppressed())
        .containsExactly(middle);
  }

  @Test
  void releaseThrowingOneInstanceTwiceCarriesItOnce() {
    SandboxEstablishmentException launchFailure = new SandboxEstablishmentException("launch failed");
    IllegalStateException repeated = new IllegalStateException("repeated");

    LaunchCleanup.releaseOnto(launchFailure, () -> {
      throw repeated;
    }, () -> {
      throw repeated;
    });

    assertThat(launchFailure.getSuppressed())
        .containsExactly(repeated);
  }

  @Test
  void carrierWhoseSuppressedChainLoopsIsStillWalkedToItsEnd() {
    IllegalStateException carrier = new IllegalStateException("carrier");
    IllegalStateException loop = new IllegalStateException("loop");
    loop.addSuppressed(carrier);
    carrier.addSuppressed(loop);
    IllegalStateException next = new IllegalStateException("next");

    LaunchCleanup.suppressOnto(carrier, next);

    assertThat(carrier.getSuppressed())
        .containsExactly(loop, next);
  }

  @AfterEach
  void clearTheInterruptStatus() {
    Thread.interrupted();
  }

  @Test
  void releaseGoesOnPastCheckedFailureAndCarriesIt() {
    SandboxEstablishmentException launchFailure = new SandboxEstablishmentException("launch failed");
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");
    List<String> ran = new ArrayList<>();

    LaunchCleanup.releaseOnto(launchFailure, checked::throwUndeclared, () -> ran.add("after"));

    assertThat(ran)
        .containsExactly("after");
    assertThat(launchFailure.getSuppressed())
        .containsExactly(checked);
  }

  @Test
  void everyStepRunsUninterruptedAndTheStatusComesBackAfterThem() {
    List<Boolean> interruptedInStep = new ArrayList<>();
    Thread.currentThread()
        .interrupt();

    LaunchCleanup.runEach(
        () -> interruptedInStep.add(Thread.currentThread()
            .isInterrupted()),
        () -> interruptedInStep.add(Thread.currentThread()
            .isInterrupted())
    );

    assertThat(interruptedInStep)
        .containsExactly(false, false);
    assertThat(Thread.interrupted())
        .isTrue();
  }

  @Test
  void stepThatInterruptsItsThreadLeavesTheNextStepUninterruptedAndTheStatusSet() {
    List<Boolean> interruptedInStep = new ArrayList<>();

    LaunchCleanup.runEach(
        () -> Thread.currentThread()
            .interrupt(),
        () -> interruptedInStep.add(Thread.currentThread()
            .isInterrupted())
    );

    assertThat(interruptedInStep)
        .containsExactly(false);
    assertThat(Thread.interrupted())
        .isTrue();
  }

  @Test
  void failingStepsThrowWithTheStatusBack() {
    IllegalStateException failure = new IllegalStateException("step");
    Thread.currentThread()
        .interrupt();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      throw failure;
    }));

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(Thread.interrupted())
        .isTrue();
  }

  @Test
  void releaseOntoFailureRunsItsStepsUninterruptedAndKeepsTheStatus() {
    List<Boolean> interruptedInStep = new ArrayList<>();
    Thread.currentThread()
        .interrupt();

    LaunchCleanup.releaseOnto(new IllegalStateException("launch"), () -> interruptedInStep.add(Thread.currentThread()
        .isInterrupted()));

    assertThat(interruptedInStep)
        .containsExactly(false);
    assertThat(Thread.interrupted())
        .isTrue();
  }

  @Test
  void failureWhoseGetCauseThrowsStopsNoLaterStep() {
    IllegalStateException first = new IllegalStateException("first") {
      @Override
      public synchronized Throwable getCause() {
        throw new UnsupportedOperationException("hostile");
      }
    };
    IllegalStateException second = new IllegalStateException("second");
    List<String> ran = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      throw first;
    }, () -> {
      ran.add("second");
      throw second;
    }, () -> ran.add("third")));

    assertThat(thrown)
        .isSameAs(first);
    assertThat(ran)
        .containsExactly("second", "third");
    assertThat(first.getSuppressed())
        .containsExactly(second);
  }

  @Test
  void failureWithSuppressionOffStopsNoLaterStepAndCarriesNothing() {
    RuntimeException first = new RuntimeException("first", null, false, false) {
    };
    List<String> ran = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> LaunchCleanup.runEach(() -> {
      throw first;
    }, () -> {
      throw new IllegalStateException("second");
    }, () -> ran.add("third")));

    assertThat(thrown)
        .isSameAs(first)
        .hasNoSuppressedExceptions();
    assertThat(ran)
        .containsExactly("third");
  }
}
