package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;

final class SetupStopProbe {

  static final String GROUP = "group ";
  static final String LAUNCHING = "launching";
  static final String OUTCOME = "outcome ";
  static final String MARKER = "ran";
  static final String PID = "pid ";
  static final String SAMPLING = "sampling";
  static final String CPU = "cpu ";
  static final String DECISION = "decision ";
  static final String NONE = "-";
  private static final Duration SAMPLING_PAUSE = Duration.ofMillis(5);

  private SetupStopProbe() {
  }

  static CountedAndWall countedAndWall(List<Long> readings, Duration bound) {
    if (readings.isEmpty()) {
      return new CountedAndWall(Duration.ZERO, Duration.ZERO);
    }
    Iterator<Long> replayed = readings.iterator();
    SampledClock clock = new SampledClock(replayed::next, bound);
    long counted = 0;
    while (replayed.hasNext()) {
      counted = clock.sample();
    }
    return new CountedAndWall(Duration.ofNanos(counted), Duration.ofNanos(readings.getLast() - readings.getFirst()));
  }

  static Duration widestGap(List<Long> readings) {
    long widest = 0;
    for (int reading = 1; reading < readings.size(); reading++) {
      widest = Math.max(widest, readings.get(reading) - readings.get(reading - 1));
    }
    return Duration.ofNanos(widest);
  }

  static long launcherCpuTicks(long pid) throws IOException {
    String stat = Files.readString(Path.of("/proc", String.valueOf(pid), "stat"));
    String[] fields = stat.substring(stat.lastIndexOf(')') + 2)
        .split("\\s+");
    return Long.parseLong(fields[11]) + Long.parseLong(fields[12]);
  }

  static void main(String[] arguments) throws Exception {
    Path scratch = Path.of(arguments[0]);
    int mounts = Integer.parseInt(arguments[1]);
    Duration bound = Duration.ofSeconds(Long.parseLong(arguments[2]));
    Duration privileged = Duration.ofSeconds(Long.parseLong(arguments[3]));
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path mounted = Files.createDirectories(scratch.resolve("mounts"));
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > " + MARKER + "; exit 3")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE))
        .timeouts(SandboxTimeouts.defaults()
            .withPayloadStart(bound)
            .withPrivilegedCommand(privileged));
    for (int mount = 0; mount < mounts; mount++) {
      builder.mountReadOnly(Files.createDirectories(mounted.resolve("m" + mount)));
    }
    String stat = Files.readString(Path.of("/proc/self/stat"));
    System.out.println(GROUP + stat.substring(stat.lastIndexOf(')') + 2)
        .split(" ")[2]);
    System.out.println(PID + ProcessHandle.current()
        .pid());
    System.out.flush();
    if (!arguments[5].equals(NONE)) {
      Path go = Path.of(arguments[5]);
      while (!Files.exists(go)) {
        Thread.sleep(10);
      }
    }
    if (!arguments[4].equals(NONE)) {
      builder.mountReadOnly(Path.of(arguments[4]));
    }
    SandboxLaunchRequest request = builder.build();
    AtomicLong largestGap = new AtomicLong();
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          long last = System.nanoTime();
          while (true) {
            LockSupport.parkNanos(SAMPLING_PAUSE.toNanos());
            long now = System.nanoTime();
            largestGap.accumulateAndGet(now - last, Math::max);
            last = now;
          }
        });
    System.out.println(LAUNCHING);
    System.out.flush();
    long began = System.nanoTime();
    String outcome = null;
    AtomicLong cpuBegan = new AtomicLong();
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
        .announcingTheFirstReading(() -> {
          try {
            cpuBegan.set(launcherCpuTicks(ProcessHandle.current()
                .pid()));
          } catch (IOException unreadable) {
            throw new UncheckedIOException(unreadable);
          }
          System.out.println(CPU + cpuBegan.get());
          System.out.println(SAMPLING);
          System.out.flush();
        })
        .announcingCaptureDecision(decision -> {
          System.out.println(DECISION + decision);
          System.out.flush();
        });
    if (!arguments[6].equals(NONE)) {
      host.loadingPolicyThrough(Path.of(arguments[6]));
    }
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(request)) {
      long returned = System.nanoTime() - began;
      System.out.println(DECISION + "accepted");
      System.out.flush();
      boolean ended = process.waitFor(Duration.ofSeconds(30));
      outcome = "accepted ms=" + Duration.ofNanos(returned)
          .toMillis() + " ended=" + ended + " exit=" + process.exitCode()
          .map(String::valueOf)
          .orElse("none");
    } catch (SandboxEstablishmentException refused) {
      outcome = "refused ms=" + Duration.ofNanos(System.nanoTime() - began)
          .toMillis() + " " + refused.getMessage();
    } catch (SandboxCleanupIncompleteException late) {
      if (outcome == null || !late.resources()
          .equals(Set.of(SandboxResource.PROXY))) {
        throw late;
      }
      System.out.println("the session ended, and its proxy did not stop in its bound: " + late.getMessage());
    }
    CountedAndWall counted = countedAndWall(host.timeReadings(), bound);
    long cpuTicks = launcherCpuTicks(ProcessHandle.current()
        .pid()) - cpuBegan.get();
    System.out.println(OUTCOME + outcome + " cpu-ticks=" + cpuTicks + " counted-ms=" + counted.counted()
        .toMillis() + " wall-ms=" + counted.wall()
        .toMillis() + " gap-ms="
        + Duration.ofNanos(largestGap.get())
        .toMillis() + " capture-gap-ms=" + widestGap(host.timeReadings())
        .toMillis() + " marker=" + Files.exists(root.resolve(MARKER)) + " session=" + (host.session() == null ? "none"
        : host.sessionId()));
    System.out.flush();
    Runtime.getRuntime()
        .halt(0);
  }
}
