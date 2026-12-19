package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

final class TestPortKeepers {

  private static final String MARK = "TSTP TTIN TTOU);my $p=fork";
  private static final Duration END_LIMIT = Duration.ofSeconds(2);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);

  private TestPortKeepers() {
  }

  static MacOsPortKeeper scripted(SandboxTimeouts timeouts, SessionOutbox outbox) {
    ScriptedPortKeeperKernel kernel = ScriptedPortKeeperKernel.mirroringThisJvm();
    return new MacOsPortKeeper(kernel, new PortKeeperWatch(kernel), timeouts, outbox);
  }

  static List<Long> listed() throws IOException {
    return TestProcesses.run(List.of("/bin/ps", "-x", "-ww", "-o", "pid=,args="))
        .output()
        .lines()
        .map(String::strip)
        .filter(line -> line.contains(MARK))
        .map(line -> line.split("\\s+", 2)[0])
        .map(Long::parseLong)
        .toList();
  }

  static long recordedIn(Path session) throws IOException {
    return Files.readAllLines(session.resolve(MacOsSessionMetadata.FILE_NAME))
        .stream()
        .filter(line -> line.startsWith("port-keeper "))
        .map(line -> line.split(" ")[1])
        .filter(pid -> pid.matches("[1-9][0-9]*"))
        .mapToLong(Long::parseLong)
        .findFirst()
        .orElse(-1);
  }

  static boolean gone(long keeper) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    List<Long> keepers = listed();
    while (keepers.contains(keeper) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      keepers = listed();
    }
    boolean stillListed = keepers.contains(keeper);
    return !stillListed;
  }

  static List<Long> leftSince(List<Long> before) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    List<Long> left = newSince(before);
    while (!left.isEmpty() && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      left = newSince(before);
    }
    System.out.println("port keepers left " + left);
    return left;
  }

  static void endIfStillListed(long pid) throws IOException {
    List<Long> keepers = listed();
    if (pid > 1 && keepers.contains(pid)) {
      ProcessHandle.of(pid)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
  }

  private static List<Long> newSince(List<Long> before) throws IOException {
    List<Long> now = listed();
    return now.stream()
        .filter(pid -> !before.contains(pid))
        .toList();
  }
}
