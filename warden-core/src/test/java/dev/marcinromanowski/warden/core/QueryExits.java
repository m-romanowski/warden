package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;

final class QueryExits {

  private static final long POLL_NANOS = TimeUnit.MICROSECONDS.toNanos(200);
  private static final int BYTES_PER_EXIT = 2;

  private final Path command;
  private final Path exitLog;
  private final List<Long> exits = new CopyOnWriteArrayList<>();
  private final AtomicBoolean watching = new AtomicBoolean(true);
  private final Thread thread;

  private QueryExits(Path command, Path exitLog) {
    this.command = command;
    this.exitLog = exitLog;
    thread = Thread.ofPlatform()
        .daemon()
        .start(this::watch);
  }

  static QueryExits around(Path netstat, Path directory) throws IOException {
    Path exitLog = Files.createFile(Files.createDirectories(directory)
        .resolve("query-exits"));
    Path command = directory.resolve("netstat");
    Files.writeString(command, "#!/bin/sh\n" + netstat + " \"$@\"\nstatus=$?\necho x >> '" + exitLog + "'\nexit $status\n");
    Files.setPosixFilePermissions(command, PosixFilePermissions.fromString("rwx------"));
    return new QueryExits(command, exitLog);
  }

  Path command() {
    return command;
  }

  private void watch() {
    long logged = 0;
    while (watching.get()) {
      long size = sizeOf(exitLog);
      long seen = System.nanoTime();
      for (long exit = logged / BYTES_PER_EXIT; exit < size / BYTES_PER_EXIT; exit++) {
        exits.add(seen);
      }
      logged = Math.max(logged, size);
      LockSupport.parkNanos(POLL_NANOS);
    }
  }

  private static long sizeOf(Path file) {
    try {
      return Files.size(file);
    } catch (IOException unreadable) {
      return 0;
    }
  }

  long lastExitBefore(long nanos) {
    return exits.stream()
        .filter(exit -> exit - nanos <= 0)
        .reduce((first, second) -> second)
        .orElse(0L);
  }

  int exits() {
    return exits.size();
  }

  void stop() throws InterruptedException {
    watching.set(false);
    thread.join();
  }
}
