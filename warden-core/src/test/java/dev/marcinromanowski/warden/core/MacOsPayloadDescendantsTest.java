package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class MacOsPayloadDescendantsTest {
  @Test
  void recordedChildrenRemainOwnedAfterRootExitAndReparenting() {
    StubProcessHandle root = live();
    StubProcessHandle child = childOf(root);
    try (var descendants = new MacOsPayloadDescendants(root, _ -> false)) {
      root.descendants.clear();
      root.alive = false;
      child.parent = Optional.empty();
      descendants.refresh();
      assertThat(descendants.snapshot())
          .containsExactly(child);
      assertThat(child.destroyForcibly())
          .isTrue();
      assertThat(descendants.snapshot())
          .isEmpty();
    }
  }

  @Test
  void anOwnedOrphanCanIntroduceAnotherGenerationAfterRootExit() {
    StubProcessHandle root = live();
    StubProcessHandle child = childOf(root);
    try (var descendants = new MacOsPayloadDescendants(root, _ -> false)) {
      root.descendants.clear();
      root.alive = false;
      child.parent = Optional.empty();
      StubProcessHandle grandchild = childOf(child);
      descendants.refresh();
      assertThat(descendants.snapshot())
          .containsExactly(child, grandchild);
    }
  }

  @Test
  void helperProcessesAndTheirDescendantsAreExcludedFromOwnership() {
    StubProcessHandle root = live();
    StubProcessHandle helper = childOf(root);
    StubProcessHandle helperChild = childOf(helper);
    root.descendants.add(helperChild);
    StubProcessHandle payloadChild = childOf(root);
    try (var descendants = new MacOsPayloadDescendants(root, handle -> handle == helper)) {
      assertThat(descendants.snapshot())
          .containsExactly(payloadChild);
    }
  }

  @Test
  void endedRootHandlesDoNotDiscoverTreesAfterPidReuse() {
    StubProcessHandle root = live();
    try (var descendants = new MacOsPayloadDescendants(root, _ -> false)) {
      root.alive = false;
      childOf(root);
      int previousReads = root.descendantReads;
      descendants.refresh();
      assertThat(root.descendantReads)
          .isEqualTo(previousReads);
      assertThat(descendants.snapshot())
          .isEmpty();
    }
  }

  @Test
  void candidatesAreNotAdoptedIfTheirOwnerEndsDuringDiscovery() {
    StubProcessHandle root = live();
    childOf(root);
    root.onDescendants = () -> root.alive = false;
    try (var descendants = new MacOsPayloadDescendants(root, _ -> false)) {
      assertThat(descendants.snapshot())
          .isEmpty();
    }
  }

  @Test
  void validatedChildrenStayRetainedWhenTheRootExitsWhileOtherCandidatesAreExamined() {
    StubProcessHandle root = live();
    StubProcessHandle validated = childOf(root);
    StubProcessHandle later = childOf(root);
    try (var descendants = new MacOsPayloadDescendants(root, candidate -> {
      if (candidate == later) {
        root.alive = false;
        return true;
      }
      return false;
    })) {
      assertThat(root.alive)
          .isFalse();
      assertThat(descendants.snapshot())
          .containsExactly(validated);
    }
  }

  @Test
  void terminationWaitsForTheInFlightValidationBeforeTakingItsInitialGraceSnapshot() throws Exception {
    StubProcessHandle root = live();
    StubProcessHandle child = live();
    CountDownLatch validating = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    AtomicBoolean first = new AtomicBoolean(true);
    Thread scanning = null;
    Thread terminating = null;
    try (var descendants = new MacOsPayloadDescendants(root, candidate -> {
      if (candidate == child && first.getAndSet(false)) {
        validating.countDown();
        try {
          if (!release.await(2, TimeUnit.SECONDS)) {
            throw new IllegalStateException("The validation fixture was not released");
          }
        } catch (InterruptedException failure) {
          throw new IllegalStateException(failure);
        }
      }
      return false;
    })) {
      child.parent = Optional.of(root);
      root.descendants.add(child);
      scanning = Thread.ofVirtual()
          .start(descendants::refresh);
      assertThat(validating.await(2, TimeUnit.SECONDS))
          .isTrue();
      assertThat(descendants.snapshot())
          .isEmpty();
      terminating = Thread.ofVirtual()
          .start(() -> descendants.refreshForTermination(Duration.ofSeconds(2)));
      long deadline = System.nanoTime() + Duration.ofSeconds(1)
          .toNanos();
      while (terminating.isAlive() && terminating.getState() != Thread.State.TIMED_WAITING && System.nanoTime() < deadline) {
        Thread.sleep(1);
      }
      assertThat(terminating.getState())
          .isEqualTo(Thread.State.TIMED_WAITING);
      release.countDown();
      terminating.join(2000);
      assertThat(terminating.isAlive())
          .isFalse();
      assertThat(descendants.snapshot())
          .containsExactly(child);
    } finally {
      release.countDown();
      if (scanning != null) {
        scanning.join(2000);
      }
      if (terminating != null) {
        terminating.join(2000);
      }
    }
  }

  @Test
  void validatedChildrenArePublishedBeforeTheRemainingScanFinishes() throws Exception {
    StubProcessHandle root = live();
    StubProcessHandle first = live();
    StubProcessHandle later = live();
    CountDownLatch scanningLater = new CountDownLatch(1);
    CountDownLatch continueScan = new CountDownLatch(1);
    Thread scanning = null;
    try (var descendants = new MacOsPayloadDescendants(root, candidate -> {
      if (candidate == later) {
        scanningLater.countDown();
        try {
          if (!continueScan.await(2, TimeUnit.SECONDS)) {
            throw new IllegalStateException("the test did not release the remaining scan");
          }
        } catch (InterruptedException failure) {
          Thread.currentThread()
              .interrupt();
          throw new IllegalStateException(failure);
        }
      }
      return false;
    })) {
      first.parent = Optional.of(root);
      later.parent = Optional.of(root);
      root.descendants.addAll(java.util.List.of(first, later));
      scanning = Thread.ofVirtual()
          .start(descendants::refresh);
      assertThat(scanningLater.await(2, TimeUnit.SECONDS))
          .isTrue();
      descendants.refresh();
      assertThat(descendants.snapshot())
          .containsExactly(first);
      root.alive = false;
      first.parent = Optional.empty();
      descendants.close();
      continueScan.countDown();
      scanning.join(2000);
      assertThat(scanning.isAlive())
          .isFalse();
      assertThat(descendants.snapshot())
          .containsExactly(first);
    } finally {
      continueScan.countDown();
      if (scanning != null) {
        scanning.join(2000);
      }
    }
  }

  @Test
  void theBackgroundObserverCapturesChildrenWithoutCallerSnapshots() throws Exception {
    StubProcessHandle root = live();
    try (var descendants = new MacOsPayloadDescendants(root, _ -> false)) {
      descendants.watch();
      StubProcessHandle child = childOf(root);
      long deadline = System.nanoTime() + Duration.ofSeconds(2)
          .toNanos();
      while (!descendants.snapshot()
          .contains(child) && System.nanoTime() < deadline) {
        Thread.sleep(5);
      }
      assertThat(descendants.snapshot())
          .containsExactly(child);
      root.descendants.clear();
      root.alive = false;
      child.parent = Optional.empty();
      descendants.refresh();
      assertThat(descendants.snapshot())
          .containsExactly(child);
    }
  }

  @Test
  void discoveryFailureKeepsKnownHandlesReadableAndIsReportedWhenClosing() {
    StubProcessHandle root = live();
    StubProcessHandle child = childOf(root);
    var failure = new IllegalStateException("discovery unavailable");
    var descendants = new MacOsPayloadDescendants(root, _ -> false);
    root.onDescendants = () -> {
      throw failure;
    };
    descendants.refresh();
    assertThat(descendants.snapshot())
        .containsExactly(child);
    assertThatThrownBy(descendants::close)
        .isSameAs(failure);
  }

  @Test
  void failedLivenessObservationKeepsPreviouslyValidatedHandlesReadable() {
    StubProcessHandle root = live();
    StubProcessHandle first = childOf(root);
    StubProcessHandle unreadable = childOf(root);
    var descendants = new MacOsPayloadDescendants(root, _ -> false);
    IllegalStateException failure = new IllegalStateException("retained child liveness unavailable");
    unreadable.onIsAlive = () -> {
      throw failure;
    };

    assertThat(descendants.snapshot())
        .containsExactly(first, unreadable);
    assertThatThrownBy(descendants::close)
        .isSameAs(failure);
  }

  @Test
  void failedHelperExclusionKeepsKnownHandlesWithoutAdoptingAnUncheckedCandidate() {
    StubProcessHandle root = live();
    final StubProcessHandle first = childOf(root);
    StubProcessHandle unreadable = childOf(root);
    AtomicBoolean refuseObservation = new AtomicBoolean();
    LinkageError failure = new LinkageError("helper identity unavailable");
    var descendants = new MacOsPayloadDescendants(root, candidate -> {
      if (candidate == unreadable && refuseObservation.get()) {
        throw failure;
      }
      return false;
    });
    refuseObservation.set(true);
    childOf(root);
    descendants.refresh();

    assertThat(descendants.snapshot())
        .containsExactly(first, unreadable);
    assertThatThrownBy(descendants::close)
        .isSameAs(failure);
  }

  @Test
  void failureOfThePostDiscoveryRootCheckIsReportedWhenClosing() throws Exception {
    StubProcessHandle root = live();
    AtomicInteger stateReads = new AtomicInteger();
    CountDownLatch checkFailed = new CountDownLatch(1);
    LinkageError failure = new LinkageError("post-discovery root state unavailable");
    var descendants = new MacOsPayloadDescendants(root, _ -> false, () -> {
      if (stateReads.incrementAndGet() == 3) {
        checkFailed.countDown();
        throw failure;
      }
      return true;
    });
    try {
      descendants.watch();
      assertThat(checkFailed.await(2, TimeUnit.SECONDS))
          .isTrue();
      assertThatThrownBy(descendants::close)
          .isSameAs(failure);
    } finally {
      catchThrowable(descendants::close);
    }
  }

  @Test
  void closingPreventsLaterDiscovery() {
    StubProcessHandle root = live();
    var descendants = new MacOsPayloadDescendants(root, _ -> false);
    descendants.close();
    childOf(root);
    descendants.refresh();
    assertThat(descendants.snapshot())
        .isEmpty();
  }

  private StubProcessHandle live() {
    StubProcessHandle handle = new StubProcessHandle();
    handle.alive = true;
    return handle;
  }

  private StubProcessHandle childOf(StubProcessHandle parent) {
    StubProcessHandle child = live();
    child.parent = Optional.of(parent);
    parent.descendants.add(child);
    return child;
  }
}
