package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class PrivilegedProcessesTest {

  private static final Duration STOPPED = Duration.ofSeconds(12);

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
  void commandWhoseWaitIsStoppedForTwelveSecondsCountsOnlyOneStepOfTheGapAndEndsWithinPrivilegedCommand() {
    long[] now = {0};

    int exitCode = PrivilegedProcesses.awaitExit(new StoppedDuringItsWaitProcess(now, STOPPED, Duration.ofMillis(400)), List.of("load"),
        Duration.ofSeconds(1), () -> now[0]);

    assertThat(exitCode)
        .isZero();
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

    Throwable thrown = catchThrowable(() -> PrivilegedProcesses.awaitExit(new StoppedDuringItsWaitProcess(now, STOPPED,
        Duration.ofSeconds(2)), List.of("load"), Duration.ofSeconds(1), () -> now[0]));

    assertThat(thrown)
        .isInstanceOf(PrivilegedOutcomeUnknownException.class)
        .hasMessage("Privileged command timed out: [load]");
    assertThat(Duration.ofNanos(now[0])
        .minus(STOPPED))
        .isBetween(Duration.ofMillis(750), Duration.ofSeconds(1));
  }

  @Test
  void loadCommandOnAnInterruptedThreadIsRefusedAtOnceWithTheInterruptAsItsCauseAndTheStatusKept() throws Exception {
    Process command = TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 0.3"));
    Thread.currentThread()
        .interrupt();

    Throwable thrown = catchThrowable(() -> PrivilegedProcesses.awaitExit(command, List.of("load"), Duration.ofSeconds(5),
        System::nanoTime));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(PrivilegedOutcomeUnknownException.class)
        .hasMessage("Interrupted while running privileged command: [load]")
        .hasCauseInstanceOf(InterruptedException.class);
    assertThat(kept)
        .isTrue();
    assertThat(command.waitFor(5, TimeUnit.SECONDS))
        .isTrue();
  }

  private static Process quickRelease() {
    try {
      return TestProcesses.start(List.of("/bin/sh", "-c", "/bin/sleep 0.2"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }
}
