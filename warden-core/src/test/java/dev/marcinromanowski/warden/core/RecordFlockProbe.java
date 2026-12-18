package dev.marcinromanowski.warden.core;

import java.lang.foreign.Arena;
import java.nio.file.Path;

final class RecordFlockProbe implements AutoCloseable {

  private static final int O_RDONLY = 0;
  private final Path record;
  private final int descriptor;
  private boolean closed;

  private RecordFlockProbe(Path record, int descriptor) {
    this.record = record;
    this.descriptor = descriptor;
  }

  static RecordFlockProbe on(Path directory) {
    Path record = directory.resolve(MacOsSessionMetadata.FILE_NAME);
    int descriptor;
    try (Arena arena = Arena.ofConfined()) {
      descriptor = ErrnoCalls.call(MacOsLeaseCalls.OPEN, arena, () -> {}, arena.allocateFrom(record.toString()),
          O_RDONLY | MacOsSessionLease.O_NOFOLLOW | MacOsSessionLease.O_CLOEXEC, 0);
    }
    if (descriptor < 0) {
      throw new IllegalStateException("cannot open the session record " + record + ", errno " + -descriptor);
    }
    return new RecordFlockProbe(record, descriptor);
  }

  synchronized String ownerLock() {
    int locked = flock(MacOsSessionLease.LOCK_EX | MacOsSessionLease.LOCK_NB);
    if (locked == -MacOsSessionLease.WOULD_BLOCK) {
      return "held";
    }
    if (locked != 0) {
      return "flock errno " + -locked + " on " + record;
    }
    int unlocked = flock(MacOsSessionLease.LOCK_UN);
    return unlocked == 0 ? "free" : "unlock errno " + -unlocked + " on " + record;
  }

  @Override
  public synchronized void close() {
    if (closed) {
      return;
    }
    closed = true;
    try (Arena arena = Arena.ofConfined()) {
      ErrnoCalls.call(MacOsLeaseCalls.CLOSE, arena, () -> {}, descriptor);
    }
  }

  private int flock(int operation) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(MacOsLeaseCalls.FLOCK, arena, () -> {}, descriptor, operation);
    }
  }
}
