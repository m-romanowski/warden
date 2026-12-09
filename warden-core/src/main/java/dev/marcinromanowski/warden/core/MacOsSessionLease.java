package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

final class MacOsSessionLease implements AutoCloseable {
  private final Path path;
  private final FileChannel channel;
  private final FileLock lock;
  private boolean closed;

  private MacOsSessionLease(Path path, FileChannel channel, FileLock lock) {
    this.path = path;
    this.channel = channel;
    this.lock = lock;
  }

  Path path() {
    return path;
  }

  FileChannel channel() {
    return channel;
  }

  private static final Set<Path> OPENED = ConcurrentHashMap.newKeySet();

  static Optional<MacOsSessionLease> acquire(Path directory) throws IOException {
    Path path = directory.toRealPath()
        .resolve(MacOsSessionMetadata.FILE_NAME);
    if (!OPENED.add(path)) {
      return Optional.empty();
    }
    FileChannel channel = null;
    try {
      MacOsSessionFile.verifyAttributes(path, false);
      channel = FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
      FileChannel opened = channel;
      FileLock lock = LaunchInterrupts.apartFromInterrupts(opened::tryLock);
      if (lock == null) {
        channel.close();
        OPENED.remove(path);
        return Optional.empty();
      }
      return Optional.of(new MacOsSessionLease(path, channel, lock));
    } catch (IOException | RuntimeException | Error failure) {
      closeFailedOpen(path, channel, failure);
      throw failure;
    }
  }

  private static void closeFailedOpen(Path path, FileChannel channel, Throwable failure) {
    try {
      if (channel != null) {
        ResourceCleanup.afterFailure(failure, () -> closeChannel(channel));
      }
    } finally {
      OPENED.remove(path);
    }
  }

  @Override
  public synchronized void close() {
    if (closed) {
      return;
    }
    closed = true;
    try {
      ResourceCleanup.runAll(this::release, () -> closeChannel(channel));
    } finally {
      OPENED.remove(path);
    }
  }

  private void release() {
    try {
      if (lock.isValid()) {
        lock.release();
      }
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot release macOS session ownership lock", failure);
    }
  }

  private static void closeChannel(FileChannel channel) {
    try {
      channel.close();
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot close macOS session ownership channel", failure);
    }
  }
}
