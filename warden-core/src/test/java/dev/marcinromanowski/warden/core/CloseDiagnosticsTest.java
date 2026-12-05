package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class CloseDiagnosticsTest {

  private final List<String> delivered = new CopyOnWriteArrayList<>();
  private final List<String> deliveredOn = new CopyOnWriteArrayList<>();

  @Test
  void lineWithNoCloseUnderWayIsDeliveredAtOnceOnItsProducersThread() throws Exception {
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record);

    Thread producer = Thread.ofPlatform()
        .name("producer")
        .start(() -> diagnostics.attended("before any close"));
    producer.join();

    assertThat(deliveredOn)
        .containsExactly("producer: before any close");
  }

  @Test
  void enterWhoseListCannotBeBuiltLeavesLinesOfOtherThreadsDeliveredAtOnce() throws Exception {
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record, new CloseDiagnosticsSeams(() -> {
      throw new OutOfMemoryError("no list");
    }, CloseDiagnosticsSeams.SYSTEM.failureThreads(), line -> {}));

    Throwable thrown = catchThrowable(diagnostics::enter);
    Thread producer = Thread.ofPlatform()
        .name("producer")
        .start(() -> diagnostics.attended("after the failed enter"));
    producer.join();

    assertThat(thrown)
        .isInstanceOf(OutOfMemoryError.class);
    assertThat(deliveredOn)
        .containsExactly("producer: after the failed enter");
  }

  @Test
  void linesOfOtherThreadsPastTheCapAreCountedInOneLine() throws Exception {
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record);
    diagnostics.enter();
    Thread producer = Thread.ofPlatform()
        .start(() -> {
          for (int line = 0; line < 1500; line++) {
            diagnostics.unattended("shared " + line);
          }
        });
    producer.join();

    diagnostics.leaveAndDeliver();

    assertThat(delivered)
        .hasSize(1001)
        .startsWith("shared 0")
        .endsWith("500 diagnostics lines produced during this close were dropped at the cap of 1000");
  }

  @Test
  void ownLinesPastTheCapDropTheLaterOnesWithTheKeptLineAmongThem() {
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record);
    diagnostics.enter();
    for (int line = 0; line < 1200; line++) {
      diagnostics.attended("own " + line);
    }
    diagnostics.attended("kept sandbox session s");

    diagnostics.leaveAndDeliver();

    assertThat(delivered)
        .hasSize(1001)
        .doesNotContain("kept sandbox session s")
        .endsWith("201 diagnostics lines produced during this close were dropped at the cap of 1000");
  }

  @Test
  void consumerErrorOnTheFirstOfThreeLinesStillDeliversAllThree() {
    List<String> seen = new ArrayList<>();
    CloseDiagnostics diagnostics = CloseDiagnostics.over(line -> {
      seen.add(line);
      if (line.equals("first")) {
        throw new NoClassDefFoundError("consumer class");
      }
    });
    diagnostics.enter();
    diagnostics.attended("first");
    diagnostics.attended("second");
    diagnostics.attended("third");

    List<CollectedFailure> collected = diagnostics.leaveAndDeliver();

    assertThat(seen)
        .containsExactly("first", "second", "third");
    assertThat(collected)
        .singleElement()
        .satisfies(failure -> assertThat(failure.failure())
            .isInstanceOf(NoClassDefFoundError.class));
  }

  @Test
  void interruptTheConsumerRaisesDuringDeliveryIsKept() {
    CloseDiagnostics diagnostics = CloseDiagnostics.over(line -> Thread.currentThread()
        .interrupt());
    diagnostics.enter();
    diagnostics.attended("raises an interrupt");

    diagnostics.leaveAndDeliver();
    boolean kept = Thread.interrupted();

    assertThat(kept)
        .isTrue();
  }

  @Test
  void interruptOfTheClosingThreadIsClearedForTheDeliveryAndSetAgainAfter() {
    List<Boolean> interruptedWhileDelivered = new ArrayList<>();
    CloseDiagnostics diagnostics = CloseDiagnostics.over(line -> interruptedWhileDelivered.add(Thread.currentThread()
        .isInterrupted()));
    diagnostics.enter();
    diagnostics.attended("delivered");

    Thread.currentThread()
        .interrupt();
    diagnostics.leaveAndDeliver();
    boolean kept = Thread.interrupted();

    assertThat(interruptedWhileDelivered)
        .containsExactly(false);
    assertThat(kept)
        .isTrue();
  }

  @Test
  void failureThreadThatCannotStartHandsTheFailureToTheClosingThreadsHandler() {
    List<Throwable> handled = new CopyOnWriteArrayList<>();
    IllegalStateException failure = new IllegalStateException("unattended consumer failure");
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record, new CloseDiagnosticsSeams(
        CloseDiagnosticsSeams.SYSTEM.ownLines(), failures -> {
          throw new OutOfMemoryError("unable to create native thread: possibly out of memory");
        }, line -> {}));
    Thread.UncaughtExceptionHandler before = Thread.currentThread()
        .getUncaughtExceptionHandler();
    Thread.currentThread()
        .setUncaughtExceptionHandler((thread, thrown) -> handled.add(thrown));
    Throwable thrown;
    try {
      thrown = catchThrowable(() -> diagnostics.handOverUnattended(new ArrayList<>(List.of(failure))));
    } finally {
      Thread.currentThread()
          .setUncaughtExceptionHandler(before);
    }

    assertThat(thrown)
        .isNull();
    assertThat(handled)
        .containsExactly(failure);
  }

  @Test
  void unattendedFailureGoesToTheFailureThreadsHandlerAndNeverToTheCallersThread() throws Exception {
    List<Throwable> callersHandler = new CopyOnWriteArrayList<>();
    AtomicReference<Throwable> failureThreads = new AtomicReference<>();
    CountDownLatch handed = new CountDownLatch(1);
    IllegalStateException failure = new IllegalStateException("unattended consumer failure");
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record, new CloseDiagnosticsSeams(
        CloseDiagnosticsSeams.SYSTEM.ownLines(), failures -> {
          Thread thread = CloseDiagnosticsSeams.SYSTEM.failureThreads()
              .apply(failures);
          thread.setUncaughtExceptionHandler((ignored, thrown) -> {
            failureThreads.set(thrown);
            handed.countDown();
          });
          return thread;
        }, line -> {}));
    Thread.UncaughtExceptionHandler before = Thread.currentThread()
        .getUncaughtExceptionHandler();
    Thread.currentThread()
        .setUncaughtExceptionHandler((thread, thrown) -> callersHandler.add(thrown));
    try {
      diagnostics.handOverUnattended(new ArrayList<>(List.of(failure)));
      assertThat(handed.await(5, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      Thread.currentThread()
          .setUncaughtExceptionHandler(before);
    }

    assertThat(failureThreads.get())
        .isSameAs(failure);
    assertThat(callersHandler)
        .isEmpty();
  }

  @Test
  void twoClosersEachDeliverTheirOwnLinesAndTheLastToLeaveTheSharedOnes() throws Exception {
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record);
    CountDownLatch bothIn = new CountDownLatch(2);
    CountDownLatch firstOut = new CountDownLatch(1);
    Thread first = Thread.ofPlatform()
        .name("first")
        .start(() -> {
          diagnostics.enter();
          diagnostics.attended("first's own");
          bothIn.countDown();
          awaitQuietly(bothIn);
          diagnostics.leaveAndDeliver();
          firstOut.countDown();
        });
    Thread second = Thread.ofPlatform()
        .name("second")
        .start(() -> {
          diagnostics.enter();
          diagnostics.attended("second's own");
          bothIn.countDown();
          awaitQuietly(bothIn);
          CountDownLatch produced = new CountDownLatch(1);
          Thread.ofPlatform()
              .name("producer")
              .start(() -> {
                diagnostics.unattended("shared");
                produced.countDown();
              });
          awaitQuietly(produced);
          awaitQuietly(firstOut);
          diagnostics.leaveAndDeliver();
        });
    first.join();
    second.join();

    assertThat(deliveredOn)
        .containsExactlyInAnyOrder("first: first's own", "second: second's own", "second: shared");
  }

  @Test
  void sharedLineBufferedBeforeTheFirstCloserLeavesIsDeliveredByTheLastToLeave() throws Exception {
    CloseDiagnostics diagnostics = CloseDiagnostics.over(this::record);
    CountDownLatch bothIn = new CountDownLatch(2);
    CountDownLatch produced = new CountDownLatch(1);
    CountDownLatch firstOut = new CountDownLatch(1);
    Thread first = Thread.ofPlatform()
        .name("first")
        .start(() -> {
          diagnostics.enter();
          bothIn.countDown();
          awaitQuietly(produced);
          diagnostics.leaveAndDeliver();
          firstOut.countDown();
        });
    Thread second = Thread.ofPlatform()
        .name("second")
        .start(() -> {
          diagnostics.enter();
          bothIn.countDown();
          awaitQuietly(bothIn);
          Thread.ofPlatform()
              .name("producer")
              .start(() -> {
                diagnostics.unattended("shared");
                produced.countDown();
              });
          awaitQuietly(firstOut);
          diagnostics.leaveAndDeliver();
        });
    first.join();
    second.join();

    assertThat(deliveredOn)
        .containsExactly("second: shared");
  }

  private void record(String line) {
    delivered.add(line);
    deliveredOn.add(Thread.currentThread()
        .getName() + ": " + line);
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(5, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
