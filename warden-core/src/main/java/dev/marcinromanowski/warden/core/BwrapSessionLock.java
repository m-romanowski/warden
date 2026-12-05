package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

record BwrapSessionLock(
    Path root,
    FileChannel channel,
    FileLock lock
) implements AutoCloseable {

  private static final Path PROC = Path.of("/proc");
  private static final String LOCK_FILE_SUFFIX = ".lock";
  private static final String OWNER_FILE_SUFFIX = ".owner";
  private static final Set<PosixFilePermission> OWNER_ONLY =
      PosixFilePermissions.fromString("rw-------");
  private static final Set<FileChannel> KEPT_OPEN_FOR_THE_OWNER = ConcurrentHashMap.newKeySet();

  static Optional<BwrapSessionLock> tryAcquire(Path root) throws IOException {
    return tryAcquire(root, PROC);
  }

  static Optional<BwrapSessionLock> tryAcquire(Path root, Path proc) throws IOException {
    synchronized (acrossClassLoaders(root)) {
      Optional<SessionOwner> owner = SessionOwner.readFrom(ownerFile(root));
      if (owner.filter(recorded -> recorded.isAlive(proc))
          .isPresent()) {
        return Optional.empty();
      }
      Optional<FileChannel> opened = openedLockFile(root);
      if (opened.isEmpty()) {
        return Optional.empty();
      }
      return locked(root, opened.get(), proc);
    }
  }

  private static Optional<FileChannel> openedLockFile(Path root) throws IOException {
    Path lock = lockFile(root);
    FileChannel channel = FileChannel.open(
        lock,
        Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE),
        PosixFilePermissions.asFileAttribute(OWNER_ONLY)
    );
    try {
      Files.setPosixFilePermissions(lock, OWNER_ONLY);
      return Optional.of(channel);
    } catch (NoSuchFileException _) {
      closeQuietly(channel);
      return Optional.empty();
    } catch (IOException | RuntimeException e) {
      closeQuietly(channel);
      throw e;
    }
  }

  private static Optional<BwrapSessionLock> locked(Path root, FileChannel channel, Path proc) throws IOException {
    FileLock lock;
    try {
      lock = channel.tryLock();
    } catch (OverlappingFileLockException overlapping) {
      KEPT_OPEN_FOR_THE_OWNER.add(channel);
      throw overlapping;
    } catch (IOException | RuntimeException e) {
      closeQuietly(channel);
      throw e;
    }
    if (lock == null) {
      closeQuietly(channel);
      return Optional.empty();
    }
    try {
      SessionOwner.ofThisJvm(proc)
          .writeTo(ownerFile(root));
      return Optional.of(new BwrapSessionLock(root, channel, lock));
    } catch (IOException | RuntimeException e) {
      closeQuietly(channel);
      throw e;
    }
  }

  @Override
  public void close() {
    synchronized (acrossClassLoaders(root)) {
      releaseQuietly(lock);
      closeQuietly(channel);
      deleteQuietly(ownerFile(root));
      deleteQuietly(lockFile(root));
    }
  }

  private static String acrossClassLoaders(Path root) {
    String name = "dev.marcinromanowski.warden.session-lock:" + root;
    return name.intern();
  }

  private static Path lockFile(Path root) {
    return root.resolveSibling(root.getFileName() + LOCK_FILE_SUFFIX);
  }

  private static Path ownerFile(Path root) {
    return root.resolveSibling(root.getFileName() + OWNER_FILE_SUFFIX);
  }

  private static void deleteQuietly(Path file) {
    try {
      Files.deleteIfExists(file);
    } catch (IOException _) {
      return;
    }
  }

  private static void releaseQuietly(FileLock lock) {
    try {
      lock.release();
    } catch (IOException _) {
      return;
    }
  }

  private static void closeQuietly(FileChannel channel) {
    try {
      channel.close();
    } catch (IOException _) {
      return;
    }
  }
}
