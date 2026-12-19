package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Map;

final class MacOsSessionLease {

  static final int O_RDWR = 0x2;
  static final int O_NOFOLLOW = 0x100;
  static final int O_CLOEXEC = 0x100_0000;
  static final int O_CREAT = 0x200;
  static final int LOCK_EX = 2;
  static final int LOCK_NB = 4;
  static final int LOCK_UN = 8;
  static final int WOULD_BLOCK = 35;
  static final int RENAME_EXCL = 0x4;
  private static final int NO_SUCH_FILE = 2;
  private Path path;
  private final int descriptor;
  private final MacOsStatLayout layout;
  private boolean released;

  private MacOsSessionLease(Path path, int descriptor, MacOsStatLayout layout) {
    this.path = path;
    this.descriptor = descriptor;
    this.layout = layout;
  }

  static MacOsLeaseAcquire acquire(Path directory) throws IOException {
    return acquire(directory, CurrentPlatform.current());
  }

  static MacOsLeaseAcquire acquire(Path directory, String platform) throws IOException {
    return acquire(directory, platform, () -> {});
  }

  static MacOsLeaseAcquire acquire(Path directory, String platform, Runnable afterTheOpen) throws IOException {
    return acquire(directory, MacOsSessionMetadata.FILE_NAME, platform, afterTheOpen);
  }

  static MacOsLeaseAcquire acquire(Path directory, String name, String platform, Runnable afterTheOpen) throws IOException {
    final MacOsStatLayout layout = MacOsStatLayout.of(platform);
    Path path;
    try {
      path = directory.toRealPath()
          .resolve(name);
    } catch (NoSuchFileException _) {
      return new Gone();
    }
    int descriptor;
    try (Arena arena = Arena.ofConfined()) {
      descriptor = ErrnoCalls.call(MacOsLeaseCalls.OPEN, arena, afterTheOpen, arena.allocateFrom(path.toString()),
          O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0);
    }
    if (descriptor == -NO_SUCH_FILE) {
      return new Gone();
    }
    if (descriptor < 0) {
      throw new IOException("Cannot open macOS session ownership file " + path + ", errno " + -descriptor);
    }
    int locked = flock(descriptor, LOCK_EX | LOCK_NB);
    if (locked == -WOULD_BLOCK) {
      closeDescriptor(descriptor);
      return new Busy();
    }
    MacOsSessionLease lease = new MacOsSessionLease(path, descriptor, layout);
    try {
      if (locked != 0) {
        throw new IOException("Cannot lock macOS session ownership file " + path + ", errno " + -locked);
      }
      if (lease.unlinked()) {
        lease.release();
        return new Gone();
      }
      lease.verify(false);
      return new Acquired(lease);
    } catch (IOException | RuntimeException | Error failure) {
      ResourceCleanup.afterFailure(failure, lease::release);
      throw failure;
    }
  }

  synchronized Path path() {
    return path;
  }

  synchronized void publishAs(String name, Runnable afterTheRename) throws IOException {
    requireHeld();
    Path target = path.resolveSibling(name);
    int renamed;
    try (Arena arena = Arena.ofConfined()) {
      renamed = ErrnoCalls.call(MacOsLeaseCalls.RENAMEX_NP, arena, () -> {}, arena.allocateFrom(path.toString()),
          arena.allocateFrom(target.toString()), RENAME_EXCL);
    }
    if (renamed != 0) {
      throw new IOException("Cannot publish macOS session ownership file " + path + " as " + name + ", errno " + -renamed);
    }
    afterTheRename.run();
    path = target;
    if (!stillNamed()) {
      throw new IOException("The published macOS session ownership file " + target + " is not the file this lease holds");
    }
    verify(false);
  }

  synchronized void verify(boolean empty) throws IOException {
    MacOsLeaseStatus status = status();
    MacOsSessionFile.verifyStatus(path, status.mode(), status.links(), status.uid(), status.size(), empty);
  }

  synchronized boolean stillNamed() throws IOException {
    MacOsLeaseStatus status = status();
    Map<String, Object> named;
    try {
      named = Files.readAttributes(path, "unix:dev,ino", LinkOption.NOFOLLOW_LINKS);
    } catch (NoSuchFileException _) {
      return false;
    }
    Number device = (Number) named.get("dev");
    Number inode = (Number) named.get("ino");
    return device.intValue() == status.device() && inode.longValue() == status.inode();
  }

  private synchronized boolean unlinked() throws IOException {
    MacOsLeaseStatus status = status();
    return status.links() == 0;
  }

  synchronized long size() throws IOException {
    MacOsLeaseStatus status = status();
    return status.size();
  }

  synchronized void readFully(byte[] into, long position) throws IOException {
    requireHeld();
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment buffer = arena.allocate(Math.max(1, into.length));
      long done = 0;
      while (done < into.length) {
        long read = ErrnoCalls.callLong(MacOsLeaseCalls.PREAD, arena, () -> {}, descriptor, buffer.asSlice(done),
            (long) into.length - done, position + done);
        if (read < 0) {
          throw new IOException("Cannot read macOS session ownership file " + path + ", errno " + -read);
        }
        if (read == 0) {
          throw new IOException("Truncated macOS session ownership file " + path);
        }
        done += read;
      }
      MemorySegment.copy(buffer, ValueLayout.JAVA_BYTE, 0, into, 0, into.length);
    }
  }

  synchronized void writeFully(byte[] data, long position) throws IOException {
    requireHeld();
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment buffer = arena.allocate(Math.max(1, data.length));
      MemorySegment.copy(data, 0, buffer, ValueLayout.JAVA_BYTE, 0, data.length);
      long done = 0;
      while (done < data.length) {
        long written = ErrnoCalls.callLong(MacOsLeaseCalls.PWRITE, arena, () -> {}, descriptor, buffer.asSlice(done),
            (long) data.length - done, position + done);
        if (written <= 0) {
          throw new IOException("Cannot write macOS session ownership file " + path + ", errno " + -written);
        }
        done += written;
      }
    }
  }

  synchronized void truncate(long size) throws IOException {
    requireHeld();
    int result;
    try (Arena arena = Arena.ofConfined()) {
      result = ErrnoCalls.call(MacOsLeaseCalls.FTRUNCATE, arena, () -> {}, descriptor, size);
    }
    if (result != 0) {
      throw new IOException("Cannot truncate macOS session ownership file " + path + ", errno " + -result);
    }
  }

  synchronized void force() throws IOException {
    requireHeld();
    int result;
    try (Arena arena = Arena.ofConfined()) {
      result = ErrnoCalls.call(MacOsLeaseCalls.FSYNC, arena, () -> {}, descriptor);
    }
    if (result != 0) {
      throw new IOException("Cannot sync macOS session ownership file " + path + ", errno " + -result);
    }
  }

  synchronized boolean held() {
    return !released;
  }

  synchronized void release() {
    if (released) {
      return;
    }
    released = true;
    int unlocked = flock(descriptor, LOCK_UN);
    int closed = closeDescriptor(descriptor);
    if (unlocked != 0 || closed != 0) {
      throw new UncheckedIOException(new IOException("Cannot release macOS session ownership lock " + path + ": unlock errno "
          + -unlocked + ", close errno " + -closed));
    }
  }

  private MacOsLeaseStatus status() throws IOException {
    requireHeld();
    return layout.status(descriptor, path);
  }

  private void requireHeld() throws IOException {
    if (released) {
      throw new IOException("macOS session ownership lock " + path + " was released");
    }
  }

  private static int flock(int descriptor, int operation) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(MacOsLeaseCalls.FLOCK, arena, () -> {}, descriptor, operation);
    }
  }

  private static int closeDescriptor(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(MacOsLeaseCalls.CLOSE, arena, () -> {}, descriptor);
    }
  }

  static final class Gone implements MacOsLeaseAcquire {

    private Gone() {
    }
  }

  static final class Busy implements MacOsLeaseAcquire {

    private Busy() {
    }
  }

  static final class Acquired implements MacOsLeaseAcquire {

    private final MacOsSessionLease lease;

    private Acquired(MacOsSessionLease lease) {
      this.lease = lease;
    }

    MacOsSessionLease lease() {
      return lease;
    }
  }
}
