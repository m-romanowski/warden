package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.Arena;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

final class MacOsSessionRootLock {

  static final String FILE_NAME = "m-root-lock";
  private static final int PRIVATE_MODE = 0x180;
  private static final int O_RDWR = 0x2;
  private static final int O_NOFOLLOW = 0x100;
  private static final int O_CLOEXEC = 0x100_0000;
  private static final int O_CREAT = 0x200;
  private static final int O_EXCL = 0x800;
  private static final int NO_SUCH_FILE = 2;
  private static final int EXISTS = 17;
  private static final int LOCK_EX = 2;
  private static final int LOCK_NB = 4;
  private static final int LOCK_UN = 8;
  private static final int WOULD_BLOCK = 35;
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(10);
  private final Path path;
  private final int descriptor;
  private final boolean waited;
  private final Held held;
  private boolean released;

  private MacOsSessionRootLock(Path path, int descriptor, boolean waited) {
    this.path = path;
    this.descriptor = descriptor;
    this.waited = waited;
    this.held = new Held(this);
  }

  static MacOsSessionRootLock take(Path root, DirectoryAcl acl, Duration wait, Runnable afterTheFirstBusyPoll) {
    Path path = root.resolve(FILE_NAME);
    long deadline = System.nanoTime() + wait.toNanos();
    boolean waited = false;
    while (true) {
      int descriptor = open(path);
      try {
        verify(path, descriptor, acl);
        Runnable firstBusyPoll = waited ? () -> {} : afterTheFirstBusyPoll;
        waited |= waitFor(path, descriptor, deadline, wait, firstBusyPoll);
        if (stillNamed(path, descriptor)) {
          return new MacOsSessionRootLock(path, descriptor, waited);
        }
        flock(descriptor, LOCK_UN);
      } catch (RuntimeException | Error failure) {
        ResourceCleanup.afterFailure(failure, () -> closeDescriptor(descriptor));
        throw failure;
      }
      closeDescriptor(descriptor);
      if (System.nanoTime() - deadline >= 0) {
        throw new SandboxEstablishmentException("The macOS session root lock " + path + " was replaced each time this launch locked"
            + " it during the whole " + wait + " this launch may wait for it, so warden refuses this launch");
      }
    }
  }

  private static int open(Path path) {
    while (true) {
      int created = openWith(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_CREAT | O_EXCL);
      if (created >= 0) {
        return madePrivate(path, created);
      }
      if (created != -EXISTS) {
        throw new SandboxEstablishmentException("Cannot open the macOS session root lock " + path + ", errno " + -created);
      }
      int opened = openWith(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
      if (opened >= 0) {
        return opened;
      }
      if (opened != -NO_SUCH_FILE) {
        throw new SandboxEstablishmentException("Cannot open the macOS session root lock " + path + ", errno " + -opened);
      }
    }
  }

  private static int madePrivate(Path path, int created) {
    int changed = fchmod(created);
    if (changed != 0) {
      closeDescriptor(created);
      throw new SandboxEstablishmentException("Cannot make the macOS session root lock " + path + " private, errno " + -changed);
    }
    return created;
  }

  private static int openWith(Path path, int flags) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(MacOsLeaseCalls.OPEN, arena, () -> {}, arena.allocateFrom(path.toString()), flags, PRIVATE_MODE);
    }
  }

  private static int fchmod(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(MacOsLeaseCalls.FCHMOD, arena, () -> {}, descriptor, (short) PRIVATE_MODE);
    }
  }

  private static void verify(Path path, int descriptor, DirectoryAcl acl) {
    try {
      MacOsLeaseStatus status = status(path, descriptor);
      MacOsSessionFile.verifyStatus(path, status.mode(), status.links(), status.uid(), status.size(), false);
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Cannot read the macOS session root lock " + path, failure);
    } catch (SandboxEstablishmentException refused) {
      throw new SandboxEstablishmentException("The macOS session root lock must be a private regular file: " + path, refused);
    }
    if (acl.hasEntries(path)) {
      throw new SandboxEstablishmentException("The macOS session root lock must have no ACL entries: " + path);
    }
  }

  private static MacOsLeaseStatus status(Path path, int descriptor) throws IOException {
    return MacOsStatLayout.of(CurrentPlatform.current())
        .status(descriptor, path);
  }

  private static boolean stillNamed(Path path, int descriptor) {
    try {
      MacOsLeaseStatus locked = status(path, descriptor);
      Map<String, Object> named = Files.readAttributes(path, "unix:dev,ino,nlink", LinkOption.NOFOLLOW_LINKS);
      Number links = (Number) named.get("nlink");
      Number device = (Number) named.get("dev");
      Number inode = (Number) named.get("ino");
      return locked.links() == 1 && links.intValue() == 1 && device.intValue() == locked.device()
          && inode.longValue() == locked.inode();
    } catch (NoSuchFileException gone) {
      return false;
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Cannot read the macOS session root lock " + path, failure);
    }
  }

  private static boolean waitFor(Path path, int descriptor, long deadline, Duration wait, Runnable afterTheFirstBusyPoll) {
    boolean waited = false;
    while (true) {
      int locked = flock(descriptor, LOCK_EX | LOCK_NB);
      if (locked == 0) {
        return waited;
      }
      if (locked != -WOULD_BLOCK) {
        throw new SandboxEstablishmentException("Cannot lock the macOS session root lock " + path + ", errno " + -locked);
      }
      if (!waited) {
        waited = true;
        afterTheFirstBusyPoll.run();
      }
      LaunchInterrupts.refuseIfInterrupted("while warden waited for the macOS session root lock " + path);
      if (System.nanoTime() - deadline >= 0) {
        throw new SandboxEstablishmentException("Another launch held the macOS session root lock " + path + " for the whole "
            + wait + " this launch may wait for it, so warden refuses this launch");
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
  }

  synchronized boolean waited() {
    return waited;
  }

  synchronized Held held() {
    return held;
  }

  static void requireHeld(Held held, Path root) {
    MacOsSessionRootLock lock = Preconditions.nonNull(held, "held")
        .target();
    Path expected = Preconditions.nonNull(root, "root")
        .resolve(FILE_NAME);
    synchronized (lock) {
      if (!lock.path.equals(expected)) {
        throw new IllegalStateException("the macOS session root lock " + lock.path + " does not cover the session root " + root);
      }
      if (lock.released) {
        throw new IllegalStateException("the macOS session root lock " + lock.path + " was released");
      }
    }
  }

  synchronized void release() {
    if (released) {
      return;
    }
    released = true;
    int unlocked = flock(descriptor, LOCK_UN);
    int closed = closeDescriptor(descriptor);
    if (unlocked != 0 || closed != 0) {
      throw new UncheckedIOException(new IOException("Cannot release the macOS session root lock " + path + ": unlock errno "
          + -unlocked + ", close errno " + -closed));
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

  static final class Held {

    private final MacOsSessionRootLock target;

    private Held(MacOsSessionRootLock target) {
      this.target = Preconditions.nonNull(target, "target");
    }

    MacOsSessionRootLock target() {
      return target;
    }
  }
}
