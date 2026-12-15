package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class ProcInfoBackendExitTest {

  private static final int BACKEND = 4242;
  private static final int UID = 501;
  private static final long UNIQUE_ID = 100;
  private static final Duration GRACE = Duration.ofMillis(100);
  private static final String UNREAPED_CHILD = "my $child = fork; POSIX::_exit(0) unless $child;"
      + " open(my $out, '>', \"$ARGV[0].next\") or die; print $out $child; close $out;"
      + " rename(\"$ARGV[0].next\", $ARGV[0]) or die; sleep 60;";

  @TempDir
  Path temporary;

  @Test
  void anotherUniqueIdUnderTheSamePidReadsEnded() {
    ScriptedProcessReads reads = new ScriptedProcessReads(running(100), running(100), running(101));
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, reads);

    boolean first = exit.ended();
    boolean second = exit.ended();

    assertThat(first)
        .isFalse();
    assertThat(second)
        .isTrue();
  }

  @Test
  void zombieUnderTheSameIdentityReadsEnded() {
    ScriptedProcessReads reads = new ScriptedProcessReads(running(100), running(100),
        MacOsProcessRead.answered(new MacOsProcessSnapshot(BACKEND, 501, 5, 100, 1)));
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, reads);

    boolean first = exit.ended();
    boolean second = exit.ended();

    assertThat(first)
        .isFalse();
    assertThat(second)
        .isTrue();
  }

  @Test
  void backendGoneBeforeTheFirstReadReadsEnded() {
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, new ScriptedProcessReads(MacOsProcessRead.gone()));

    assertThat(exit.ended())
        .isTrue();
  }

  @Test
  void signalAfterRefusedReadGoesToTheLaunchedIdentityAndThrowsTheRefusal() {
    MacOsProcessSnapshot launched = new MacOsProcessSnapshot(BACKEND, 501, 2, 100, 1);
    RefusedAfterTheFirstRead access = new RefusedAfterTheFirstRead(launched, _ -> {});
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, access);

    Throwable thrown = catchThrowable(() -> exit.signal(BackendSignal.KILL));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(RefusedAfterTheFirstRead.REFUSAL);
    assertThat(access.sent())
        .containsExactly(new SentSignal(launched, 9));
  }

  @Test
  void stopAfterAnExecSignalsTheVersionItReadsAndEndsTheProcessByTerm() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsAnotherImage();

    SessionProcessTermination.stop(exit, GRACE);

    assertThat(kernel.endedBy())
        .isEqualTo(15);
    assertThat(exit.ended())
        .isTrue();
  }

  @Test
  void signalRefusedWithEsrchByAnotherExecReadsOnceMoreAndSignalsTheNewVersion() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsAnotherImage();
    kernel.loadsAnotherImageBeforeTheNextSignal();
    kernel.clearLog();

    exit.signal(BackendSignal.TERM);

    assertThat(kernel.log())
        .containsExactly("read 501/100/8", "signal 15 to 100/8 returned 3", "read 501/100/9", "signal 15 to 100/9 returned 0");
  }

  @Test
  void stopWhoseTermMeetsAnExecStillEndsTheProcessByTerm() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsAnotherImage();
    kernel.loadsAnotherImageBeforeTheNextSignal();

    SessionProcessTermination.stop(exit, GRACE);

    assertThat(kernel.endedBy())
        .isEqualTo(15);
  }

  @Test
  void stopNeverSignalsAnotherUniqueIdUnderTheSamePid() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.reusedBy(UNIQUE_ID + 1);

    SessionProcessTermination.stop(exit, GRACE);

    assertThat(kernel.log())
        .noneMatch(line -> line.startsWith("signal "));
    assertThat(exit.ended())
        .isTrue();
  }

  @Test
  void stopNeverSignalsZombie() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.becomeZombie();

    SessionProcessTermination.stop(exit, GRACE);

    assertThat(kernel.log())
        .noneMatch(line -> line.startsWith("signal "));
    assertThat(exit.ended())
        .isTrue();
  }

  @Test
  void anEffectiveUidChangeIsNoEndAndItsStopSignalsTheProcess() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsSetUidImage(0);
    boolean endedAfterTheChange = exit.ended();

    SessionProcessTermination.stop(exit, GRACE);

    assertThat(endedAfterTheChange)
        .isFalse();
    assertThat(kernel.endedBy())
        .isEqualTo(15);
    assertThat(exit.ended())
        .isTrue();
  }

  @Test
  void refusedSignalIsReportedOnceForEachSignalOverWholeStop() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    kernel.refuse(15, 1);
    kernel.refuse(9, 1);
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);

    Throwable thrown = catchThrowable(() -> SessionProcessTermination.stop(exit, GRACE));

    assertThat(kernel.signals(9))
        .isGreaterThan(1);
    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("macOS refused signal 15 to pid=4242 uniqueId=100 with errno=1");
    assertThat(thrown.getSuppressed())
        .singleElement()
        .satisfies(suppressed -> assertThat(suppressed)
            .isInstanceOf(SandboxEstablishmentException.class)
            .hasMessage("macOS refused signal 9 to pid=4242 uniqueId=100 with errno=1"));
  }

  @Test
  void mixedReadWithoutTheSameUserCheckIsSignalledByItsUniqueIdAndItsStaleVersionIsReadAgain() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsSetUidImage(0);
    kernel.loadsAnotherImage();
    kernel.nextReadAnswers(MacOsProcessRead.withoutSameUserCheck(new MacOsProcessSnapshot(BACKEND, UID, 2, UNIQUE_ID, 8),
        ScriptedKernel.SAME_USER_REFUSAL));
    kernel.clearLog();

    exit.signal(BackendSignal.TERM);

    assertThat(kernel.log())
        .containsExactly("read 501/100/8", "signal 15 to 100/8 returned 3", "read 0/100/9", "signal 15 to 100/9 returned 0");
    assertThat(kernel.endedBy())
        .isEqualTo(15);
  }

  @Test
  void refusedReadStillSignalsTheLaunchedTokenAndCarriesThatSignalsErrno() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsAnotherImage();
    kernel.refuseReads();
    kernel.clearLog();

    Throwable thrown = catchThrowable(() -> exit.signal(BackendSignal.KILL));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(ScriptedKernel.READ_REFUSAL);
    assertThat(kernel.log())
        .containsExactly("read refused", "signal 9 to 100/7 returned 3");
    assertThat(thrown.getSuppressed())
        .singleElement()
        .satisfies(suppressed -> assertThat(suppressed)
            .hasMessage("macOS refused signal 9 to pid=4242 uniqueId=100 with errno=3"));
  }

  @Test
  void stopOverRefusedReadsCarriesTheErrnoOfEachSignalOnce() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsAnotherImage();
    kernel.refuseReads();

    Throwable thrown = catchThrowable(() -> SessionProcessTermination.stop(exit, GRACE));

    assertThat(kernel.signals(9))
        .isGreaterThan(1);
    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(ScriptedKernel.READ_REFUSAL);
    assertThat(treeOf(thrown).filter(message -> message.startsWith("macOS refused signal ")))
        .containsExactly("macOS refused signal 15 to pid=4242 uniqueId=100 with errno=3",
            "macOS refused signal 9 to pid=4242 uniqueId=100 with errno=3");
  }

  @Test
  void stopOverRefusedReadsLeavesTheRealChildOfItsScriptedPidRunning() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      ScriptedKernel kernel = new ScriptedKernel(new MacOsProcessSnapshot(shell.pid(), UID, 2, UNIQUE_ID, 7));
      final BackendExit exit = ProcInfoBackendExit.at(shell.pid(), kernel);
      kernel.loadsAnotherImage();
      kernel.refuseReads();

      Throwable thrown = catchThrowable(() -> SessionProcessTermination.stop(exit, GRACE));

      assertThat(thrown)
          .hasMessage(ScriptedKernel.READ_REFUSAL);
      assertThat(shell.child()
          .isAlive())
          .isTrue();
    }
  }

  @Test
  void stopOverAnsweredReadsListsOnlyTheScriptedDescendantsAndLeavesTheRealChildRunning() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      ScriptedKernel kernel = new ScriptedKernel(new MacOsProcessSnapshot(shell.pid(), UID, 2, UNIQUE_ID, 7));
      final BackendExit exit = ProcInfoBackendExit.at(shell.pid(), kernel);
      kernel.loadsAnotherImage();

      SessionProcessTermination.stop(exit, GRACE);

      assertThat(kernel.endedBy())
          .isEqualTo(15);
      assertThat(kernel.log())
          .contains("descendants of " + shell.pid());
      assertThat(shell.child()
          .isAlive())
          .isTrue();
    }
  }

  @Test
  void readThatAnswersAnotherUniqueIdGivesNoDescendants() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      ScriptedKernel kernel = new ScriptedKernel(new MacOsProcessSnapshot(shell.pid(), UID, 2, UNIQUE_ID, 7));
      kernel.hasDescendant(shell.child());
      BackendExit exit = ProcInfoBackendExit.at(shell.pid(), kernel);
      kernel.reusedBy(UNIQUE_ID + 1);

      assertThat(exit.descendants())
          .isEmpty();
    }
  }

  @Test
  void descendantsAreListedBeforeTheReadThatConfirmsTheLaunchedProcess() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    StubProcessHandle descendant = new StubProcessHandle();
    kernel.hasDescendant(descendant);
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.clearLog();

    List<ProcessHandle> listed = exit.descendants()
        .toList();

    assertThat(listed)
        .containsExactly(descendant);
    assertThat(kernel.log())
        .containsExactly("descendants of " + BACKEND, "read 501/100/7");
  }

  @Test
  void zombieWithTheLaunchedUniqueIdAfterTheListingKeepsTheList() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    StubProcessHandle descendant = new StubProcessHandle();
    kernel.hasDescendant(descendant);
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.becomeZombie();

    assertThat(exit.descendants())
        .containsExactly(descendant);
  }

  @Test
  void pidGoneAfterTheListingGivesNoDescendants() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    kernel.hasDescendant(new StubProcessHandle());
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.nextReadAnswers(MacOsProcessRead.gone());

    assertThat(exit.descendants())
        .isEmpty();
  }

  @Test
  void refusedReadAfterTheListingThrowsItsRefusal() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    kernel.hasDescendant(new StubProcessHandle());
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.refuseReads();

    assertThat(catchThrowable(exit::descendants))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(ScriptedKernel.READ_REFUSAL);
  }

  @Test
  void refusedReadSignalsTheVersionTheLastAnsweredReadSaw() {
    ScriptedKernel kernel = new ScriptedKernel(launched(7));
    final BackendExit exit = ProcInfoBackendExit.at(BACKEND, kernel);
    kernel.loadsAnotherImage();
    final boolean endedAtTheAnsweredRead = exit.ended();
    kernel.refuseReads();
    kernel.clearLog();

    Throwable thrown = catchThrowable(() -> exit.signal(BackendSignal.KILL));

    assertThat(endedAtTheAnsweredRead)
        .isFalse();
    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(ScriptedKernel.READ_REFUSAL)
        .hasNoSuppressedExceptions();
    assertThat(kernel.log())
        .containsExactly("read refused", "signal 9 to 100/8 returned 0");
    assertThat(kernel.endedBy())
        .isEqualTo(9);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void failedMonitorStartWhoseMonitorOutlivesItsStopReportsThatMonitor() throws Exception {
    AtomicReference<Process> started = new AtomicReference<>();
    try {
      Throwable thrown = catchThrowable(() -> MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
          Files.createDirectories(temporary.resolve("ws-survivor")), Duration.ofSeconds(1), prepared -> {
            prepared.command(List.of("/bin/sleep", "60"));
            started.set(TestProcesses.startBuilder(prepared));
            return started.get();
          }, TerminalMode.NONE, _ -> {}, monitor -> {
            ScriptedKernel kernel = new ScriptedKernel(new MacOsProcessSnapshot(Math.toIntExact(monitor.pid()), UID, 2, UNIQUE_ID,
                7));
            kernel.refuse(15, 0);
            kernel.refuse(9, 0);
            return ProcInfoBackendExit.at(monitor.pid(), kernel);
          }));

      assertThat(thrown)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageStartingWith("macOS process monitor timed out before exec handover");
      assertThat(thrown.getSuppressed())
          .anySatisfy(suppressed -> assertThat(suppressed)
              .isInstanceOf(SandboxEstablishmentException.class)
              .hasMessageContaining("pid=" + started.get()
                  .pid() + " uniqueId=100"));
    } finally {
      if (started.get() != null) {
        started.get()
            .destroyForcibly();
        started.get()
            .waitFor();
      }
    }
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void failedMonitorStartWhoseExitReadFailsOverAnExitedUnreapedMonitorSaysItsEndIsUnconfirmed() throws Exception {
    AtomicReference<Process> parent = new AtomicReference<>();
    AtomicLong unreaped = new AtomicLong();
    Path pidFile = temporary.resolve("unreaped.pid");
    try {
      Throwable thrown = catchThrowable(() -> MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
          Files.createDirectories(temporary.resolve("ws-unreaped")), Duration.ofSeconds(1), prepared -> {
            prepared.command(List.of("/usr/bin/perl", "-MPOSIX", "-e", UNREAPED_CHILD, pidFile.toString()));
            parent.set(TestProcesses.startBuilder(prepared));
            long child = awaitUnreapedChild(pidFile);
            unreaped.set(child);
            return new TerminalBackendProcess(new ProcessUnderAnotherPid(parent.get(), child));
          }, TerminalMode.NONE, _ -> {}, _ -> {
            throw new IllegalStateException("the scripted exit read was refused");
          }));
      Optional<Boolean> handleAlive = ProcessHandle.of(unreaped.get())
          .map(ProcessHandle::isAlive);
      List<String> tree = treeOf(thrown)
          .toList();
      System.out.println("OBSERVED unreaped monitor pid=" + unreaped.get() + " handle alive " + handleAlive + ", start failure "
          + tree);

      assertThat(thrown)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageStartingWith("macOS process monitor timed out before exec handover");
      assertThat(thrown.getSuppressed())
          .anySatisfy(suppressed -> assertThat(suppressed)
              .isInstanceOf(SandboxEstablishmentException.class)
              .hasMessage("could not confirm that macOS process monitor pid=" + unreaped.get()
                  + " ended after the failed start's stop"));
    } finally {
      if (parent.get() != null) {
        parent.get()
            .destroyForcibly();
        parent.get()
            .waitFor();
      }
    }
  }

  private static long awaitUnreapedChild(Path pidFile) throws IOException {
    try {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
      while (!Files.exists(pidFile)) {
        if (System.nanoTime() > deadline) {
          throw new IllegalStateException("the perl parent never wrote its child's pid");
        }
        Thread.sleep(5);
      }
      long child = Long.parseLong(Files.readString(pidFile)
          .strip());
      while (!isUnreaped(child)) {
        if (System.nanoTime() > deadline) {
          throw new IllegalStateException("pid " + child + " never read as an exited, unreaped child");
        }
        Thread.sleep(5);
      }
      return child;
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IOException("interrupted while the unreaped child was awaited", interrupted);
    }
  }

  private static boolean isUnreaped(long pid) throws IOException, InterruptedException {
    Process ps = TestProcesses.startBuilder(TestProcesses.builder(List.of("/bin/ps", "-o", "stat=", "-p", Long.toString(pid)))
        .redirectErrorStream(true));
    String state = new String(ps.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8);
    ps.waitFor();
    return state.strip()
        .startsWith("Z");
  }

  private static Stream<String> treeOf(Throwable failure) {
    return Stream.concat(Stream.of(String.valueOf(failure.getMessage())), Arrays.stream(failure.getSuppressed())
        .flatMap(ProcInfoBackendExitTest::treeOf));
  }

  private static MacOsProcessSnapshot launched(int version) {
    return new MacOsProcessSnapshot(BACKEND, UID, 2, UNIQUE_ID, version);
  }

  private static MacOsProcessRead running(long uniqueId) {
    return MacOsProcessRead.answered(new MacOsProcessSnapshot(BACKEND, 501, 2, uniqueId, 1));
  }
}
