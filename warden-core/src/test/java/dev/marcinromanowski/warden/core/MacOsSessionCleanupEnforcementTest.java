package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.Writer;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionCleanupEnforcementTest {
  private static final String LAUNCHD = "1";
  private static final int KILL = 9;
  private static final int NO_SUCH_PROCESS = 3;
  private static final String SLEEP = "/bin/sleep";

  @TempDir
  private Path temporary;

  @Test
  void setsidMembersThatContinueEachOtherInaLoopAreGoneOnceCloseReturns() throws Exception {
    MacOsSignallingMembers session = new MacOsSignallingMembers(temporary.toRealPath());
    try {
      List<ProcessHandle> members;
      try (SandboxedProcess process = session.launch("pair")) {
        session.await("continued", 2);
        members = session.members();
        assertThat(members)
            .hasSize(2)
            .allSatisfy(member -> assertThat(session.parentAndState(member.pid()))
                .startsWith(LAUNCHD + " "));
        assertThat(process.isAlive())
            .isTrue();
      }
      Thread.sleep(500);

      assertThat(members)
          .filteredOn(ProcessHandle::isAlive)
          .isEmpty();
      assertThat(session.cleanups())
          .anySatisfy(cleanup -> assertThat(cleanup.killed())
              .isGreaterThanOrEqualTo(2));
    } finally {
      session.end();
    }
  }

  @Test
  void setsidMemberStoppedFromInsideThePayloadIsGoneOnceCloseReturns() throws Exception {
    MacOsSignallingMembers session = new MacOsSignallingMembers(temporary.toRealPath());
    try {
      List<ProcessHandle> members;
      try (SandboxedProcess process = session.launch("stopped")) {
        session.await("stopped", 1);
        members = session.members();
        assertThat(members)
            .singleElement()
            .satisfies(member -> assertThat(session.parentAndState(member.pid()))
                .startsWith(LAUNCHD + " T"));
        assertThat(process.isAlive())
            .isTrue();
      }
      Thread.sleep(500);

      assertThat(members)
          .filteredOn(ProcessHandle::isAlive)
          .isEmpty();
      assertThat(session.cleanups())
          .anySatisfy(cleanup -> assertThat(cleanup.killed())
              .isGreaterThanOrEqualTo(1));
    } finally {
      session.end();
    }
  }

  @Test
  void setsidMemberThatExecsItselfInaLoopIsGoneOnceCloseReturns() throws Exception {
    MacOsSignallingMembers session = new MacOsSignallingMembers(temporary.toRealPath());
    try {
      List<ProcessHandle> members;
      try (SandboxedProcess process = session.launch("exec-loop")) {
        session.await("execs", 1);
        members = session.members();
        assertThat(members)
            .singleElement()
            .satisfies(member -> assertThat(session.parentAndState(member.pid()))
                .startsWith(LAUNCHD + " "));
        assertThat(process.isAlive())
            .isTrue();
      }
      Thread.sleep(500);

      assertThat(members)
          .filteredOn(ProcessHandle::isAlive)
          .isEmpty();
      assertThat(session.cleanups())
          .anySatisfy(cleanup -> assertThat(cleanup.killed())
              .isGreaterThanOrEqualTo(1));
    } finally {
      session.end();
    }
  }

  @Test
  void killToaTokenReadBeforeAnExecIsRefusedWithEsrchWhileTheTokenReadAfterItEndsTheProcess() throws Exception {
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    for (int cycle = 0; cycle < 20; cycle++) {
      Process child = TestProcesses.start(List.of("/bin/bash", "-c", "echo ready; read line; exec " + SLEEP + " 60"));
      try {
        BufferedReader output = child.inputReader();
        assertThat(output.readLine())
            .isEqualTo("ready");
        int pid = Math.toIntExact(child.pid());
        final MacOsProcessSnapshot beforeExec = kernel.identity(pid);
        Writer input = child.outputWriter();
        input.write("exec\n");
        input.flush();
        awaitCommand(child, SLEEP);
        MacOsProcessSnapshot afterExec = kernel.identity(pid);

        assertThat(afterExec.uniqueId())
            .isEqualTo(beforeExec.uniqueId());
        assertThat(afterExec.version())
            .isNotEqualTo(beforeExec.version());
        assertThat(kernel.signal(beforeExec, KILL))
            .isEqualTo(NO_SUCH_PROCESS);
        assertThat(child.waitFor(200, TimeUnit.MILLISECONDS))
            .isFalse();
        assertThat(kernel.signal(afterExec, KILL))
            .isZero();
        assertThat(child.waitFor(5, TimeUnit.SECONDS))
            .isTrue();
        assertThat(child.exitValue())
            .isEqualTo(128 + KILL);
      } finally {
        child.destroyForcibly();
        child.waitFor();
      }
    }
  }

  private static void awaitCommand(Process process, String command) throws InterruptedException {
    long deadline = System.nanoTime() + Duration.ofSeconds(5)
        .toNanos();
    while (!process.info()
        .command()
        .map(command::equals)
        .orElse(false) && System.nanoTime() < deadline) {
      Thread.sleep(2);
    }
    assertThat(process.info()
        .command())
        .contains(command);
  }
}
