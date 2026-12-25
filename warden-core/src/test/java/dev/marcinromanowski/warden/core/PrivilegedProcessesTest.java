package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PrivilegedProcessesTest {

  private static final Duration STOPPED = Duration.ofSeconds(12);
  private static final int LONG_INPUT = 2 << 20;

  @Test
  void releaseCommandWaitsThroughAnInterruptToItsOwnEndAndKeepsTheStatus() throws Exception {
    Process command = TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 0.4; exit 3"));
    Thread caller = Thread.currentThread();
    Thread interrupter = Thread.ofPlatform()
        .start(() -> {
          SandboxedPayloadRows.pause(Duration.ofMillis(100));
          caller.interrupt();
        });

    int exitCode = PrivilegedProcesses.awaitExitThroughInterrupts(command, List.of("release"), Duration.ofSeconds(30));
    interrupter.join();

    assertThat(exitCode)
        .isEqualTo(3);
    assertThat(Thread.interrupted())
        .isTrue();
  }

  @Test
  void releaseCommandThatHangsStillEndsAtItsBound() throws Exception {
    Process command = TestProcesses.start(List.of("/bin/sleep", "60"));
    Thread.currentThread()
        .interrupt();

    Throwable thrown = catchThrowable(() -> PrivilegedProcesses.awaitExitThroughInterrupts(command, List.of("release"),
        Duration.ofMillis(300)));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(PrivilegedOutcomeUnknownException.class)
        .hasMessageContaining("timed out");
    assertThat(command.waitFor(5, TimeUnit.SECONDS))
        .isTrue();
    assertThat(kept)
        .isTrue();
  }

  @Test
  void releaseCommandRunOnInterruptedThreadWaitsForItsOwnEndWithoutSpinningAndKeepsTheStatus() {
    List<List<String>> started = new ArrayList<>();
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    Thread.currentThread()
        .interrupt();
    long cpuBefore = threads.getCurrentThreadCpuTime();

    Throwable thrown = catchThrowable(() -> PrivilegedProcesses.requireSuccess(PrivilegedProcesses.exitThroughInterrupts(TestHostTools.SUDO,
        List.of("release"), "", SandboxTimeouts.defaults(), command -> {
          started.add(command);
          return quickRelease();
        })));
    Duration cpu = Duration.ofNanos(threads.getCurrentThreadCpuTime() - cpuBefore);
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isNull();
    assertThat(kept)
        .isTrue();
    assertThat(cpu)
        .isLessThan(Duration.ofMillis(100));
    assertThat(started)
        .containsExactly(List.of(TestHostTools.SUDO.toString(), "-n", "release"));
  }

  @Test
  void releaseCommandWhoseWaitIsStoppedForTwelveSecondsCountsOnlyOneStepOfTheGapAndEndsWithinPrivilegedCommand() {
    long[] now = {0};

    int exitCode = PrivilegedProcesses.awaitExitThroughInterrupts(new StoppedDuringItsWaitProcess(now, STOPPED, Duration.ofMillis(400)),
        List.of("release"), Duration.ofSeconds(1), () -> now[0]);

    assertThat(exitCode)
        .isZero();
  }

  @Test
  void commandStillRunningOnceItsCountedWaitReachesPrivilegedCommandIsTimedOutAfterOneStepOfTheGap() {
    long[] now = {0};

    Throwable thrown = catchThrowable(() -> PrivilegedProcesses.awaitExitThroughInterrupts(new StoppedDuringItsWaitProcess(now, STOPPED,
        Duration.ofSeconds(2)), List.of("load"), Duration.ofSeconds(1), () -> now[0]));

    assertThat(thrown)
        .isInstanceOf(PrivilegedOutcomeUnknownException.class)
        .hasMessage("Privileged command timed out: [load]");
    assertThat(Duration.ofNanos(now[0])
        .minus(STOPPED))
        .isBetween(Duration.ofMillis(750), Duration.ofSeconds(1));
  }

  @Test
  void loadCommandOnAnInterruptedThreadRunsToItsOwnEndAndKeepsTheStatusForTheLaunchToRefuse() throws Exception {
    Process command = TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 0.3"));
    Thread.currentThread()
        .interrupt();

    int exitCode = PrivilegedProcesses.awaitExitThroughInterrupts(command, List.of("load"), Duration.ofSeconds(5), System::nanoTime);
    boolean kept = Thread.interrupted();

    assertThat(exitCode)
        .isZero();
    assertThat(kept)
        .isTrue();
    assertThat(command.isAlive())
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "/usr/bin/head -c 1048577 > /dev/null; "})
  void commandThatEndsBeforeItReadItsInputIsAnsweredWithItsExitAndItsWords(String readFirst) {
    PrivilegedExit exit = load(readFirst + "echo 'session profile body is too large' >&2; exit 64", SandboxTimeouts.defaults());

    Throwable refused = catchThrowable(() -> PrivilegedProcesses.requireSuccess(exit));

    assertThat(refused)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("exit=64")
        .hasMessageContaining("session profile body is too large");
    assertThat(refused.getSuppressed())
        .singleElement()
        .isInstanceOf(IOException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"exit 0", "exec 3<&0; /bin/sleep 2 <&3 > /dev/null 2>&1 & exit 0"})
  void exitOfZeroBeforeTheWholeInputWasTakenIsNoSuccess(String script) {
    Throwable thrown = catchThrowable(() -> load("echo passed; " + script, SandboxTimeouts.defaults()
        .withPrivilegedOutputDrain(Duration.ofMillis(300))));

    assertThat(thrown)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("without taking its whole input")
        .hasMessageContaining("passed")
        .hasCauseInstanceOf(IOException.class);
  }

  @Test
  void commandThatNeitherReadsNorEndsIsTimedOutWithItsInputUnwritten() {
    Throwable thrown = catchThrowable(() -> load("exec /bin/sleep 20", SandboxTimeouts.defaults()
        .withPrivilegedCommand(SandboxTimeouts.MINIMUM_PRIVILEGED_COMMAND)));

    assertThat(thrown)
        .isInstanceOf(PrivilegedOutcomeUnknownException.class)
        .hasMessageContaining("timed out");
  }

  @Test
  void commandThatTakesItsInputAfterTheCallerWasInterruptedPassesWithItsWordsAndKeepsTheStatus() throws Exception {
    Thread caller = Thread.currentThread();
    Thread interrupter = Thread.ofPlatform()
        .start(() -> {
          SandboxedPayloadRows.pause(Duration.ofMillis(100));
          caller.interrupt();
        });

    PrivilegedExit exit = load("/bin/sleep 0.4; /usr/bin/wc -c; /bin/sleep 0.5 & exit 0", SandboxTimeouts.defaults());

    assertThat(Thread.interrupted())
        .isTrue();
    interrupter.join();
    assertThat(exit.code())
        .isZero();
    assertThat(exit.brokenInput())
        .isEmpty();
    assertThat(exit.output()
        .strip())
        .isEqualTo(String.valueOf(LONG_INPUT));
  }

  @Test
  void commandWhoseChildHoldsTheInputIsTimedOutWithoutWaitingForTheChild() {
    long before = System.nanoTime();

    Throwable thrown = catchThrowable(() -> load("exec 3<&0; /bin/sleep 12 <&3 > /dev/null 2>&1 & wait", SandboxTimeouts.defaults()
        .withPrivilegedCommand(SandboxTimeouts.MINIMUM_PRIVILEGED_COMMAND)));
    Duration taken = Duration.ofNanos(System.nanoTime() - before);

    assertThat(thrown)
        .isInstanceOf(PrivilegedOutcomeUnknownException.class)
        .hasMessageContaining("timed out");
    assertThat(taken)
        .isLessThan(Duration.ofSeconds(8));
  }

  @Test
  void writeThatEndsInAnErrorIsNoInputTaken() {
    OutOfMemoryError ofTheWrite = new OutOfMemoryError("no memory for the bytes");
    OutputStream failing = new OutputStream() {
      @Override
      public void write(int octet) {
        throw ofTheWrite;
      }
    };

    Throwable thrown = catchThrowable(() -> PrivilegedProcesses.exitThroughInterrupts(TestHostTools.SUDO, List.of("load"), "body",
        SandboxTimeouts.defaults(), command -> new AnsweringProcess(0, "", failing)));

    assertThat(thrown)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("without taking its whole input")
        .hasRootCause(ofTheWrite);
  }

  @Test
  void emptyInputIsClosedOnTheCallersThread() {
    AtomicReference<Thread> closer = new AtomicReference<>();
    OutputStream recording = new ByteArrayOutputStream() {
      @Override
      public void close() {
        closer.set(Thread.currentThread());
      }
    };

    PrivilegedExit exit = PrivilegedProcesses.exitThroughInterrupts(TestHostTools.SUDO, List.of("unload"), "",
        SandboxTimeouts.defaults(), command -> new AnsweringProcess(0, "", recording));

    assertThat(exit.brokenInput())
        .isEmpty();
    assertThat(closer)
        .hasValue(Thread.currentThread());
  }

  private static PrivilegedExit load(String script, SandboxTimeouts timeouts) {
    return PrivilegedProcesses.exitThroughInterrupts(TestHostTools.SUDO, List.of("load"), "#".repeat(LONG_INPUT), timeouts,
        command -> started(script));
  }

  private static Process quickRelease() {
    return started("/bin/sleep 0.2");
  }

  private static Process started(String script) {
    try {
      return TestProcesses.start(List.of("/bin/sh", "-c", script));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }
}
