package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class InitParentDeathOrderEnforcementTest {

  private static final int RUNS = 200;
  private static final int SIGKILL = 9;
  private static final int SIGCONT = 18;
  private static final int SIGSTOP = 19;
  private static final Set<String> WAITING_ON_A_CHILD = Set.of("do_wait", "kernel_wait4");
  private static final long POLL_NANOS = TimeUnit.MICROSECONDS.toNanos(100);
  private static final Duration FIND_LIMIT = Duration.ofSeconds(5);
  private static final Duration STOP_LIMIT = Duration.ofSeconds(1);
  private static final Duration OUTLIVES = Duration.ofSeconds(1);
  private static final Duration END_LIMIT = Duration.ofSeconds(5);
  private static final FfmPidfdBinding PIDFDS = FfmPidfdBinding.link();

  @TempDir
  private Path scratch;

  @Test
  void initStoppedAsSoonAsItsFirstChildAppearsCanOutliveItsKilledOuter() throws Exception {
    Map<String, Integer> outcomes = stopKillAndResume(false);
    System.out.println("OBSERVED stopped at the first child " + outcomes);

    assertThat(outcomes.getOrDefault("outlived", 0))
        .isPositive();
    assertThat(outcomes.getOrDefault("unstopped", 0))
        .isZero();
  }

  @Test
  void initStoppedOnceItWaitsForItsChildEndsWithItsKilledOuter() throws Exception {
    Map<String, Integer> outcomes = stopKillAndResume(true);
    System.out.println("OBSERVED stopped in wait4 " + outcomes);

    assertThat(outcomes)
        .containsOnlyKeys("ended with the outer");
  }

  private Map<String, Integer> stopKillAndResume(boolean inWait) throws IOException {
    Map<String, Integer> outcomes = new TreeMap<>();
    Map<String, Integer> refusals = new TreeMap<>();
    for (int run = 0; run < RUNS; run++) {
      String[] outcome = {"no seam"};
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.before(outer -> outcome[0] = stopKillAndResume(outer, until(() -> initOf(
          outer.pid())), inWait));
      Path root = Files.createDirectories(scratch.resolve("order-" + inWait + "-" + run));
      try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
          .launch(SandboxedPayloadRows.request(scratch, root.getFileName()
              .toString(), List.of("/bin/sh", "-c", "exit 3"), 0))) {
        process.waitFor(END_LIMIT);
      } catch (SandboxEstablishmentException refused) {
        refusals.merge(refused.getMessage()
            .contains("so warden let no payload go") ? "refused, warden let no payload go" : "refused", 1, Integer::sum);
      }
      outcomes.merge(outcome[0], 1, Integer::sum);
    }
    System.out.println("OBSERVED launches refused in wait " + inWait + " " + refusals);
    return outcomes;
  }

  private static String stopKillAndResume(Process outer, long init, boolean inWait) {
    long initFd = PIDFDS.open(init);
    long child = until(() -> firstChild(init));
    if (initFd < 0 || child <= 0) {
      return "no init or child";
    }
    if (inWait && until(() -> inWait4(init)) <= 0) {
      PIDFDS.sendSignal((int) initFd, SIGKILL);
      PIDFDS.close((int) initFd);
      return "never in wait4";
    }
    long childFd = PIDFDS.open(child);
    PIDFDS.sendSignal((int) initFd, SIGSTOP);
    if (childFd >= 0) {
      PIDFDS.sendSignal((int) childFd, SIGSTOP);
    }
    final boolean stopped = until(() -> stopped(init), STOP_LIMIT) > 0;
    outer.destroyForcibly();
    try {
      outer.waitFor(END_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
    String afterTheReap = read(init, "status");
    PIDFDS.sendSignal((int) initFd, SIGCONT);
    SandboxedPayloadRows.pause(OUTLIVES);
    boolean outlived = PIDFDS.poll((int) initFd, 0) == 0;
    System.out.println("OBSERVED init " + init + " in wait " + inWait + " stopped " + stopped + " after the reap state "
        + field(afterTheReap, "State") + " pending " + field(afterTheReap, "SigPnd") + " shared " + field(afterTheReap, "ShdPnd")
        + " outlived " + outlived);
    PIDFDS.sendSignal((int) initFd, SIGKILL);
    PIDFDS.poll((int) initFd, (int) END_LIMIT.toMillis());
    PIDFDS.close((int) initFd);
    if (childFd >= 0) {
      PIDFDS.close((int) childFd);
    }
    if (!stopped) {
      return "unstopped";
    }
    return outlived ? "outlived" : "ended with the outer";
  }

  private static long until(LongSupplier found) {
    return until(found, FIND_LIMIT);
  }

  private static long until(LongSupplier found, Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    while (System.nanoTime() - deadline < 0) {
      long value = found.getAsLong();
      if (value > 0) {
        return value;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return -1;
  }

  private static long initOf(long outer) {
    String children = read(outer, "task/" + outer + "/children");
    if (children.isBlank() || children.startsWith("unreadable")) {
      return -1;
    }
    for (String child : children.strip()
        .split(" ")) {
      String namespaceField = field(read(Long.parseLong(child), "status"), "NSpid");
      String[] namespacePids = namespaceField.split("\\s+");
      if (namespacePids.length > 1 && namespacePids[namespacePids.length - 1].equals("1")) {
        return Long.parseLong(child);
      }
    }
    return -1;
  }

  private static long firstChild(long pid) {
    String children = read(pid, "task/" + pid + "/children");
    return children.isBlank() || children.startsWith("unreadable") ? -1 : Long.parseLong(children.strip()
        .split(" ")[0]);
  }

  private static long inWait4(long pid) {
    String wchan = read(pid, "wchan");
    return WAITING_ON_A_CHILD.contains(wchan.strip()) ? 1L : -1L;
  }

  private static long stopped(long pid) {
    String state = state(pid);
    return state.startsWith("T") ? 1L : -1L;
  }

  private static String state(long pid) {
    return field(read(pid, "status"), "State");
  }

  private static String field(String status, String name) {
    return status.lines()
        .filter(line -> line.startsWith(name + ":"))
        .map(line -> line.substring(name.length() + 1)
            .strip())
        .findFirst()
        .orElse("gone");
  }

  private static String read(long pid, String file) {
    try {
      return Files.readString(Path.of("/proc", String.valueOf(pid), file));
    } catch (IOException | RuntimeException unreadable) {
      return "unreadable " + unreadable;
    }
  }
}
