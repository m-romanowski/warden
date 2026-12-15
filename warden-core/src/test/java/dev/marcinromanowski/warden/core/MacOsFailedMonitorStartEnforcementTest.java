package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsFailedMonitorStartEnforcementTest {

  private static final Duration BOUND = Duration.ofSeconds(10);
  private static final Duration CLEANUP_BOUND = Duration.ofSeconds(60);
  private static final int SIGNALLED = 128;

  @TempDir
  Path temporary;

  @Test
  void mechanismFailedMonitorStartsCleanupEndsTheExecdMonitorBySignalThatReturnedZero() throws Exception {
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    RecordingProcessAccess recorded = new RecordingProcessAccess(kernel);
    FailedMonitorStart failed = FailedMonitorStart.begin(temporary.resolve("delivered"), recorded);
    Process monitor = failed.monitor();
    List<ProcessHandle> descendants = new ArrayList<>();
    try {
      boolean fifoMade = awaitExists(Path.of(failed.elsewhere() + "-in"));
      MacOsProcessRead afterExec = kernel.read(Math.toIntExact(monitor.pid()));
      String image = monitor.info()
          .command()
          .orElse("unknown");
      descendants.addAll(monitor.descendants()
          .toList());
      boolean startReturned = failed.start()
          .join(CLEANUP_BOUND);
      boolean monitorEnded = monitor.waitFor(BOUND.toSeconds(), TimeUnit.SECONDS);
      String exitValue = monitorEnded ? Integer.toString(monitor.exitValue()) : "none";
      List<Integer> delivered = recorded.signals()
          .stream()
          .filter(line -> line.endsWith(" returned 0"))
          .map(line -> Integer.parseInt(line.split(" ")[1]))
          .toList();
      String measured = "exit read " + versionOf(recorded.reads()
          .getFirst()) + ", after the exec " + versionOf(afterExec) + " (" + image + ", fifo " + fifoMade + "), start returned "
          + startReturned + " with " + failed.thrown()
          .get() + ", signals " + recorded.signals() + ", monitor ended " + monitorEnded + ", exit value " + exitValue;
      System.out.println(measured);

      SoftAssertions.assertSoftly(soft -> {
        soft.assertThat(measured)
            .contains("start returned true with dev.marcinromanowski.warden.api.SandboxEstablishmentException: "
                + "macOS process monitor timed out before exec handover");
        soft.assertThat(delivered)
            .isNotEmpty();
        soft.assertThat(monitorEnded)
            .isTrue();
        soft.assertThat(exitValue)
            .isEqualTo(delivered.isEmpty() ? "no signal returned 0" : Integer.toString(SIGNALLED + delivered.getFirst()));
      });
    } finally {
      monitor.destroyForcibly();
      descendants.forEach(ProcessHandle::destroyForcibly);
      assertThat(monitor.waitFor(BOUND.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      assertThat(failed.start()
          .join(CLEANUP_BOUND))
          .isTrue();
      assertThat(descendants)
          .noneMatch(ProcessHandle::isAlive);
    }
  }

  @Test
  void controlFailedMonitorStartWhoseSignalsAreWithheldLeavesTheMonitorRunningAndReportsIt() throws Exception {
    RecordingProcessAccess withheld = RecordingProcessAccess.withholdingSignals(MacOsNativeProcessAccess.open());
    FailedMonitorStart failed = FailedMonitorStart.begin(temporary.resolve("withheld"), withheld);
    Process monitor = failed.monitor();
    List<ProcessHandle> descendants = new ArrayList<>();
    try {
      assertThat(awaitExists(Path.of(failed.elsewhere() + "-in")))
          .isTrue();
      descendants.addAll(monitor.descendants()
          .toList());
      boolean startReturned = failed.start()
          .join(CLEANUP_BOUND);
      boolean aliveAfterTheStart = monitor.isAlive();
      System.out.println("withheld signals " + withheld.signals() + ", start returned " + startReturned + " with "
          + failed.thrown()
          .get() + ", monitor alive " + aliveAfterTheStart);

      assertThat(startReturned)
          .isTrue();
      assertThat(withheld.signals())
          .isNotEmpty()
          .allMatch(line -> line.endsWith(" withheld"));
      assertThat(aliveAfterTheStart)
          .isTrue();
      assertThat(failed.thrown()
          .get()
          .getSuppressed())
          .anySatisfy(suppressed -> assertThat(suppressed)
              .hasMessageContaining("pid=" + monitor.pid() + " uniqueId="));
    } finally {
      monitor.destroyForcibly();
      descendants.forEach(ProcessHandle::destroyForcibly);
      assertThat(monitor.waitFor(BOUND.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      assertThat(monitor.exitValue())
          .isEqualTo(SIGNALLED + 9);
      assertThat(failed.start()
          .join(CLEANUP_BOUND))
          .isTrue();
      assertThat(descendants)
          .noneMatch(ProcessHandle::isAlive);
    }
  }

  private static String versionOf(MacOsProcessRead read) {
    MacOsProcessSnapshot identity = read.identity();
    if (identity == null) {
      return "gone (" + read.refusal() + ")";
    }
    return "pid version " + identity.version() + " uniqueId " + identity.uniqueId();
  }

  private static boolean awaitExists(Path path) throws InterruptedException {
    long deadline = System.nanoTime() + BOUND.toNanos();
    while (!Files.exists(path) && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
    return Files.exists(path);
  }
}
