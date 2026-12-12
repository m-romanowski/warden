package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

class SessionSinkRouterTest {

  private static final long WAIT_SECONDS = 10;
  private static final String DAEMON = "test-diagnostics";

  private final BlockingQueue<String> delivered = new LinkedBlockingQueue<>();
  private final BlockingQueue<String> failedOn = new LinkedBlockingQueue<>();
  private final DiagnosticsThread daemon = new DiagnosticsThread(task -> {
    Thread thread = new Thread(task, DAEMON);
    thread.setDaemon(true);
    thread.setUncaughtExceptionHandler((on, failure) -> failedOn.add(on.getName() + " " + failure));
    return thread;
  });

  @Test
  void deliversaLineOnTheCallingThreadWhenNoRunHoldsTheClaim() {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);

    router.accept("proxy started");

    assertThat(delivered)
        .containsExactly(Thread.currentThread()
            .getName() + " proxy started");
  }

  @Test
  void handsaFailingConsumerToTheCallingThreadsHandlerWhenNoRunHoldsTheClaim() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      throw new IllegalStateException("the consumer refused " + line);
    }, daemon);
    Thread caller = new Thread(() -> router.accept("a line"), "caller");
    caller.setUncaughtExceptionHandler((on, failure) -> failedOn.add(on.getName() + " " + failure.getMessage()));

    caller.start();
    caller.join();

    assertThat(failedOn)
        .containsExactly("caller the consumer refused a line");
  }

  @Test
  void buffersaProxyThreadsLineDuringaRunAndDeliversItOnTheReleasingThread() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);
    router.claim();
    router.accept("the run's line");
    Thread proxyThread = new Thread(() -> router.accept("closed-at-accept=3"), "proxy");
    proxyThread.start();
    proxyThread.join();
    List<String> beforeTheRelease = List.copyOf(delivered);

    List<Throwable> failures = router.release();

    assertThat(beforeTheRelease)
        .isEmpty();
    assertThat(failures)
        .isEmpty();
    String releasing = Thread.currentThread()
        .getName();
    assertThat(delivered)
        .containsExactly(releasing + " the run's line", releasing + " closed-at-accept=3");
  }

  @Test
  void deliversaRunsLinesFromEveryThreadInTheOrderTheyArrived() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);
    router.claim();
    router.accept("macOS session cleanup scans=1");
    Thread guardThread = new Thread(() -> router.accept("control-plane port 51020 after the destroy: nothing listens"), "guard");
    guardThread.start();
    guardThread.join();
    router.accept("proxy stopped port=51022");

    router.release();

    String releasing = Thread.currentThread()
        .getName();
    assertThat(delivered)
        .containsExactly(releasing + " macOS session cleanup scans=1",
            releasing + " control-plane port 51020 after the destroy: nothing listens", releasing + " proxy stopped port=51022");
  }

  @Test
  void returnsTheConsumersFailuresFromTheRelease() {
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      throw new IllegalStateException("refused " + line);
    }, daemon);
    router.claim();
    router.accept("one");
    router.accept("two");

    List<Throwable> failures = router.release();

    assertThat(failures)
        .extracting(Throwable::getMessage)
        .containsExactly("refused one", "refused two");
  }

  @Test
  void handsTheFailureOfaLineAnotherThreadProducedDuringaRunToTheDiagnosticsThread() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      throw new IllegalStateException("refused " + line);
    }, daemon);
    router.claim();
    Thread proxyThread = new Thread(() -> router.accept("closed-at-accept=3"), "proxy");
    proxyThread.start();
    proxyThread.join();

    List<Throwable> failures = router.release();

    assertThat(failures)
        .isEmpty();
    assertThat(failedOn.poll(WAIT_SECONDS, TimeUnit.SECONDS))
        .isEqualTo(DAEMON + " java.lang.IllegalStateException: refused closed-at-accept=3");
  }

  @Test
  void keepsTheBufferUntilTheLastOfTwoRunsReleases() {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);
    router.claim();
    router.claim();
    router.accept("held");

    router.release();
    List<String> afterTheFirst = List.copyOf(delivered);
    router.release();

    assertThat(afterTheFirst)
        .isEmpty();
    assertThat(delivered)
        .hasSize(1);
  }

  @Test
  void namesTheLinesDroppedAtTheCap() {
    List<String> lines = new CopyOnWriteArrayList<>();
    SessionSinkRouter router = new SessionSinkRouter(lines::add, daemon);
    router.claim();
    for (int line = 0; line < CloseDiagnosticsSeams.CAP + 2; line++) {
      router.accept("line " + line);
    }

    router.release();

    assertThat(lines)
        .hasSize(CloseDiagnosticsSeams.CAP + 1)
        .endsWith("2 diagnostics lines produced during this close were dropped at the cap of " + CloseDiagnosticsSeams.CAP);
  }

  @Test
  void deliversTheClaimantsLineAndReturnsItsFailureAfterAnotherThreadFilledTheSharedBuffer() throws InterruptedException {
    List<String> lines = new CopyOnWriteArrayList<>();
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      lines.add(line);
      if (line.equals("proxy stopped")) {
        throw new IllegalStateException("refused " + line);
      }
    }, daemon);
    router.claim();
    Thread proxyThread = new Thread(() -> {
      for (int line = 0; line < CloseDiagnosticsSeams.CAP; line++) {
        router.accept("refused=network " + line);
      }
    }, "proxy");
    proxyThread.start();
    proxyThread.join();
    router.accept("proxy stopped");

    List<Throwable> failures = router.release();

    assertThat(lines)
        .contains("proxy stopped");
    assertThat(failures)
        .extracting(Throwable::getMessage)
        .containsExactly("refused proxy stopped");
  }

  @Test
  void returnsTheFailureOfTheLineNamingTheClaimantsOwnDroppedLines() {
    String dropped = "1 diagnostics lines produced during this close were dropped at the cap of " + CloseDiagnosticsSeams.CAP;
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      if (line.equals(dropped)) {
        throw new IllegalStateException("refused " + line);
      }
    }, daemon);
    router.claim();
    for (int line = 0; line <= CloseDiagnosticsSeams.CAP; line++) {
      router.accept("line " + line);
    }

    List<Throwable> failures = router.release();

    assertThat(failures)
        .extracting(Throwable::getMessage)
        .containsExactly("refused " + dropped);
  }

  @Test
  void handsTheFailureOfTheLineNamingAnotherThreadsDroppedLinesToTheDiagnosticsThread() throws InterruptedException {
    String dropped = "1 diagnostics lines produced during this close were dropped at the cap of " + CloseDiagnosticsSeams.CAP;
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      if (line.equals(dropped)) {
        throw new IllegalStateException("refused " + line);
      }
    }, daemon);
    router.claim();
    Thread proxyThread = new Thread(() -> {
      for (int line = 0; line <= CloseDiagnosticsSeams.CAP; line++) {
        router.accept("line " + line);
      }
    }, "proxy");
    proxyThread.start();
    proxyThread.join();

    List<Throwable> failures = router.release();

    assertThat(failures)
        .isEmpty();
    assertThat(failedOn.poll(WAIT_SECONDS, TimeUnit.SECONDS))
        .isEqualTo(DAEMON + " java.lang.IllegalStateException: refused " + dropped);
  }

  @Test
  void claimantsLineAfteraNestedReleaseOnItsOwnThreadStaysAttended() {
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      throw new IllegalStateException("refused " + line);
    }, daemon);
    router.claim();
    router.claim();
    List<Throwable> inner = router.release();
    router.accept("proxy stopped");

    List<Throwable> outer = router.release();

    assertThat(inner)
        .isEmpty();
    assertThat(outer)
        .extracting(Throwable::getMessage)
        .containsExactly("refused proxy stopped");
  }

  @Test
  void firstClaimantToReleaseDeliversItsOwnLinesAndTheLastDeliversTheSharedOnes() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);
    router.claim();
    List<List<Throwable>> otherReleased = new CopyOnWriteArrayList<>();
    Thread other = new Thread(() -> {
      router.claim();
      router.accept("the other run's line");
      otherReleased.add(router.release());
    }, "other");
    Thread proxyThread = new Thread(() -> router.accept("closed-at-accept=3"), "proxy");
    proxyThread.start();
    proxyThread.join();
    other.start();
    other.join();
    List<String> afterTheOther = List.copyOf(delivered);

    router.release();

    assertThat(afterTheOther)
        .containsExactly("other the other run's line");
    assertThat(delivered)
        .containsExactly("other the other run's line", Thread.currentThread()
            .getName() + " closed-at-accept=3");
  }

  @Test
  void throwsTheConsumersFailureOnaLineOfaThreadThatDeliversInPlace() {
    IllegalStateException refused = new IllegalStateException("refused proxy started");
    SessionSinkRouter router = new SessionSinkRouter(line -> {
      throw refused;
    }, daemon);

    assertThatThrownBy(() -> router.inPlace(() -> {
      router.accept("proxy started port=47001");
      return null;
    }))
        .isSameAs(refused);
  }

  @Test
  void deliversaLineInPlaceWhileAnotherThreadsRunHoldsTheClaim() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);
    router.claim();
    Thread launching = new Thread(() -> router.inPlace(() -> {
      router.accept("proxy started port=47001");
      return null;
    }), "launching");
    launching.start();
    launching.join();
    List<String> beforeTheRelease = List.copyOf(delivered);

    router.release();

    assertThat(beforeTheRelease)
        .containsExactly("launching proxy started port=47001");
  }

  @Test
  void refusesaReleaseWithoutaClaim() {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);

    assertThatThrownBy(router::release)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("this thread holds no claim on the session's diagnostics");
  }

  @Test
  void handsaHelperThreadsLineToTheDiagnosticsThread() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);
    Thread hook = new Thread(daemon.helper(() -> router.accept("the hook's line")), "hook");

    hook.start();
    hook.join();

    assertThat(delivered.poll(WAIT_SECONDS, TimeUnit.SECONDS))
        .isEqualTo(DAEMON + " the hook's line");
  }

  @Test
  void handsaBufferReleasedOnaHookThreadToTheDiagnosticsThread() throws InterruptedException {
    SessionSinkRouter router = new SessionSinkRouter(onThread(), daemon);
    List<List<Throwable>> returned = new CopyOnWriteArrayList<>();
    Thread hook = new Thread(daemon.helper(() -> {
      router.claim();
      router.accept("buffered");
      returned.add(router.release());
    }), "hook");

    hook.start();
    hook.join();

    assertThat(delivered.poll(WAIT_SECONDS, TimeUnit.SECONDS))
        .isEqualTo(DAEMON + " buffered");
    assertThat(returned)
        .containsExactly(List.of());
  }

  @Test
  void handsaThrowableOnaHelperThreadToTheDiagnosticsThread() throws InterruptedException {
    List<String> diedOn = new CopyOnWriteArrayList<>();
    Thread helper = new Thread(daemon.helper(() -> {
      throw new StubError();
    }), "drive-helper");
    helper.setUncaughtExceptionHandler((on, failure) -> diedOn.add(on.getName()));

    helper.start();
    helper.join();

    assertThat(failedOn.poll(WAIT_SECONDS, TimeUnit.SECONDS))
        .isEqualTo(DAEMON + " " + StubError.class.getName());
    assertThat(diedOn)
        .isEmpty();
  }

  private Consumer<String> onThread() {
    return line -> delivered.add(Thread.currentThread()
        .getName() + " " + line);
  }
}
