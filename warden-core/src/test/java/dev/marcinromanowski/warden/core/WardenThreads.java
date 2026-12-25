package dev.marcinromanowski.warden.core;

import com.sun.management.HotSpotDiagnosticMXBean;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

final class WardenThreads {

  private static final Pattern THREAD = Pattern.compile("\"tid\":\\s*\"(\\d+)\"[^{}\\[\\]]*?\"name\":\\s*\"(warden-[^\"]*)\"");

  private WardenThreads() {
  }

  static List<LiveThread> live() {
    try {
      Path directory = Files.createTempDirectory("warden-threads");
      Path dump = directory.resolve("threads.json");
      try {
        ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
            .dumpThreads(dump.toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
        Matcher threads = THREAD.matcher(Files.readString(dump));
        List<LiveThread> found = new ArrayList<>();
        while (threads.find()) {
          found.add(new LiveThread(Long.parseLong(threads.group(1)), threads.group(2)));
        }
        return found;
      } finally {
        Files.deleteIfExists(dump);
        Files.delete(directory);
      }
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  static List<String> since(List<LiveThread> before) {
    Set<Long> known = before.stream()
        .map(LiveThread::tid)
        .collect(Collectors.toSet());
    return live()
        .stream()
        .filter(thread -> !known.contains(thread.tid()))
        .map(LiveThread::name)
        .toList();
  }

  static boolean endedSince(List<LiveThread> before, String name, Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    List<String> live = since(before);
    while (live.contains(name) && System.nanoTime() - deadline < 0) {
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(10));
      live = since(before);
    }
    return !live.contains(name);
  }

  static List<String> leftSince(List<LiveThread> before, Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    List<String> left = since(before);
    while (!left.isEmpty() && System.nanoTime() - deadline < 0) {
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(10));
      left = since(before);
    }
    return left;
  }
}
