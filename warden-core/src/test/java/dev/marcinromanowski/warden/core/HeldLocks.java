package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;

final class HeldLocks {

  private static final Path PROC_LOCKS = Path.of("/proc/locks");
  private static final Duration POLL = Duration.ofMillis(10);
  private static final Duration LOAD_END_LIMIT = Duration.ofSeconds(90);

  private HeldLocks() {
  }

  static void awaitHeld(Path lock, Duration limit, StartedHelperRun holder) throws IOException {
    long deadline = System.nanoTime() + limit.toNanos();
    while (!held(lock)) {
      if (System.nanoTime() - deadline >= 0) {
        IllegalStateException never = new IllegalStateException("VOID: no flock on " + lock + " was listed in " + PROC_LOCKS
            + " within " + limit.toMillis() + " ms, so the row could not order itself after the holder took its lock");
        try {
          holder.finished(LOAD_END_LIMIT);
        } catch (RuntimeException | Error unended) {
          never.addSuppressed(unended);
        }
        throw never;
      }
      SandboxedPayloadRows.pause(POLL);
    }
  }

  static boolean held(Path lock) throws IOException {
    long device;
    long inode;
    try {
      device = ((Number) Files.getAttribute(lock, "unix:dev"))
          .longValue();
      inode = ((Number) Files.getAttribute(lock, "unix:ino"))
          .longValue();
    } catch (IOException absent) {
      return false;
    }
    return listed(Files.readAllLines(PROC_LOCKS), device, inode);
  }

  static boolean listed(List<String> procLocks, long device, long inode) {
    long major = (device >>> 8) & 0xfff | (device >>> 32) & ~0xfffL;
    long minor = device & 0xff | (device >>> 12) & ~0xffL;
    Pattern line = Pattern.compile("\\bFLOCK\\b.*\\bWRITE\\b.* " + String.format("%02x:%02x:%d", major, minor, inode) + " ");
    return procLocks.stream()
        .anyMatch(listing -> line.matcher(listing)
            .find());
  }
}
