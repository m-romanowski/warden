package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsSessionRootLockTest {

  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(30);
  private static final Duration SHORTEST_WAIT = Duration.ofSeconds(1);
  private static final int OWNER_ONLY = 0600;

  @TempDir
  private Path temporary;

  @Test
  void theRootLockIsaPrivateRegularFileThatKeepsItsInodeAcrossTakes() throws Exception {
    Path root = root();
    Path lock = root.resolve(MacOsSessionRootLock.FILE_NAME);
    MacOsSessionRootLock first = take(root, new StubDirectoryAcl(), SHORTEST_WAIT);
    final Object inode = Files.getAttribute(lock, "unix:ino", LinkOption.NOFOLLOW_LINKS);
    first.release();
    MacOsSessionRootLock second = take(root, new StubDirectoryAcl(), SHORTEST_WAIT);
    second.release();

    assertThat(Files.isRegularFile(lock, LinkOption.NOFOLLOW_LINKS))
        .isTrue();
    assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(lock, LinkOption.NOFOLLOW_LINKS)))
        .isEqualTo("rw-------");
    assertThat(Files.getAttribute(lock, "unix:ino", LinkOption.NOFOLLOW_LINKS))
        .isEqualTo(inode);
  }

  @ParameterizedTest
  @ValueSource(strings = {"symlink", "directory", "fifo", "mode 0644", "second hard link", "acl entry"})
  void rootLockThatIsNotaPrivateRegularFileRefusesNamingItAndStaysInPlace(String shape) throws Exception {
    Path root = root();
    Path lock = root.resolve(MacOsSessionRootLock.FILE_NAME);
    StubDirectoryAcl acl = new StubDirectoryAcl();
    switch (shape) {
      case "symlink" -> Files.createSymbolicLink(lock, Files.createFile(temporary.resolve("target")));
      case "directory" -> Files.createDirectory(lock);
      case "fifo" -> assertThat(FifoCalls.link()
          .mkfifo(lock, OWNER_ONLY))
          .isZero();
      case "mode 0644" -> Files.createFile(lock, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(
          "rw-r--r--")));
      case "second hard link" -> Files.createLink(temporary.resolve("second-name"), Files.createFile(lock,
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))));
      case "acl entry" -> {
        Files.createFile(lock, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        acl.entries.add(lock);
      }
      default -> throw new IllegalArgumentException(shape);
    }

    Throwable refused = catchThrowable(() -> take(root, acl, SHORTEST_WAIT));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(switch (shape) {
          case "symlink" -> "Cannot open the macOS session root lock " + lock + ", errno 62";
          case "directory" -> "Cannot open the macOS session root lock " + lock + ", errno 21";
          case "fifo", "mode 0644", "second hard link" -> "The macOS session root lock must be a private regular file: " + lock;
          case "acl entry" -> "The macOS session root lock must have no ACL entries: " + lock;
          default -> throw new IllegalArgumentException(shape);
        });
    assertThat(Files.exists(lock, LinkOption.NOFOLLOW_LINKS))
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {"unlinked", "replaced"})
  void rootLockNameThatChangesBetweenTheOpenAndTheFlockIsTakenAgainSoaSecondTakeWaits(String change) throws Exception {
    Path root = root();
    Path lock = root.resolve(MacOsSessionRootLock.FILE_NAME);
    ChangingAcl changing = new ChangingAcl(lock, change.equals("unlinked") ? Optional.empty() : Optional.of(temporary.resolve(
        "moved-away")));
    MacOsSessionRootLock first = take(root, changing, SHORTEST_WAIT);
    CountDownLatch waited = new CountDownLatch(1);
    Throwable second;
    try {
      second = catchThrowable(() -> MacOsSessionRootLock.take(root, new StubDirectoryAcl(), SHORTEST_WAIT, waited::countDown)
          .release());
    } finally {
      first.release();
    }

    assertThat(changing.changed)
        .isTrue();
    assertThat(waited.getCount())
        .isZero();
    assertThat(second)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Another launch held the macOS session root lock " + lock);
    assertThat(TestSessionRoots.entries(root))
        .containsExactly(TestSessionRoots.ROOT_LOCK);
  }

  @Test
  void rootLockMadeUnderaUmaskThatClearsOwnerBitsIsStillPrivateAndTakenAgain() throws Exception {
    Path root = root();
    Process child = TestProcesses.start(List.of("/bin/sh", "-c", "umask 0277 && exec \"$0\" \"$@\"", Path.of(System.getProperty(
        "java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        MacOsSessionRootLockMain.class.getName(), root.toString()));
    assertThat(child.pid())
        .isGreaterThan(1);
    TestProcessOutput printed = TestProcessOutput.of(child);
    boolean ended;
    try {
      ended = child.waitFor(PROTOCOL_LIMIT.toSeconds(), TimeUnit.SECONDS);
    } finally {
      child.destroyForcibly();
    }
    System.out.println("UMASK child ended " + ended + " output " + printed.readSoFar());

    assertThat(ended)
        .isTrue();
    assertThat(child.exitValue())
        .isZero();
    assertThat(TestSessionRoots.entries(root))
        .containsExactly(TestSessionRoots.ROOT_LOCK);
    take(root, new StubDirectoryAcl(), SHORTEST_WAIT)
        .release();
  }

  @ParameterizedTest
  @ValueSource(strings = {"create", "recover", "removeStagedOnly"})
  void heldRootLockOfAnotherRootVouchesForNoSessionOpen(String open) throws Exception {
    Path own = Files.createDirectory(temporary.resolve("own"));
    Path other = Files.createDirectory(temporary.resolve("other"));
    Path otherRoot = LauncherSessionDirectory.prepare(other.toRealPath(), new StubDirectoryAcl());
    Path directory = TestSessionRoots.newSession(other.toRealPath(), new StubDirectoryAcl())
        .path();
    switch (open) {
      case "create" -> {
      }
      case "recover" -> TestSessions.abandoned(directory, SandboxTimeouts.defaults(), Optional.empty(), true);
      case "removeStagedOnly" -> Files.createFile(directory.resolve(MacOsSessionMetadata.STAGED_FILE_NAME),
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
      default -> throw new IllegalArgumentException(open);
    }
    final List<String> before = TestSessionRoots.entries(directory);
    MacOsSessionRootLock lock = take(LauncherSessionDirectory.prepare(own.toRealPath(), new StubDirectoryAcl()),
        new StubDirectoryAcl(), SHORTEST_WAIT);
    List<String> lines = new ArrayList<>();
    Throwable refused;
    try {
      refused = catchThrowable(() -> {
        switch (open) {
          case "create" -> MacOsSessionOwner.create(lock.held(), directory, new StubDirectoryAcl(), StubMacOsLaunchAccess::new,
              SandboxTimeouts.defaults(), lines::add);
          case "recover" -> MacOsSessionOwner.recover(lock.held(), directory, new StubDirectoryAcl(), StubMacOsLaunchAccess::new,
              SHORTEST_WAIT, lines::add);
          default -> MacOsSessionOwner.removeStagedOnly(lock.held(), directory, new StubDirectoryAcl(), lines::add, () -> {},
              _ -> {});
        }
      });
    } finally {
      lock.release();
    }

    assertThat(refused)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining(otherRoot.toString());
    assertThat(lines)
        .isEmpty();
    assertThat(TestSessionRoots.entries(directory))
        .isEqualTo(before);
    if (open.equals("recover")) {
      assertThat(TestLeases.answer(directory))
          .isEqualTo("ACQUIRED");
    }
  }

  @Test
  void takeThatOutwaitsItsBoundRefusesNamingTheRootLock() throws Exception {
    Path root = root();
    MacOsSessionRootLock holder = take(root, new StubDirectoryAcl(), SHORTEST_WAIT);
    CountDownLatch waited = new CountDownLatch(1);
    Throwable refused;
    try {
      refused = catchThrowable(() -> MacOsSessionRootLock.take(root, new StubDirectoryAcl(), SHORTEST_WAIT, waited::countDown)
          .release());
    } finally {
      holder.release();
    }

    assertThat(waited.getCount())
        .isZero();
    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Another launch held the macOS session root lock " + root.resolve(MacOsSessionRootLock.FILE_NAME)
            + " for the whole PT1S this launch may wait for it, so warden refuses this launch");
  }

  @Test
  void anInterruptOfaWaitingTakeRefusesNamingTheRootLockAndKeepsTheFlag() throws Exception {
    Path root = root();
    MacOsSessionRootLock holder = take(root, new StubDirectoryAcl(), SHORTEST_WAIT);
    CountDownLatch waited = new CountDownLatch(1);
    AtomicReference<Throwable> refused = new AtomicReference<>();
    AtomicBoolean flag = new AtomicBoolean();
    Thread taker = Thread.ofPlatform()
        .start(() -> {
          refused.set(catchThrowable(() -> MacOsSessionRootLock.take(root, new StubDirectoryAcl(), Duration.ofMinutes(10),
                  waited::countDown)
              .release()));
          flag.set(Thread.currentThread()
              .isInterrupted());
        });
    boolean polled;
    boolean ended;
    try {
      polled = waited.await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
      taker.interrupt();
      taker.join(PROTOCOL_LIMIT.toMillis());
      ended = !taker.isAlive();
    } finally {
      holder.release();
      taker.join(PROTOCOL_LIMIT.toMillis());
    }

    assertThat(polled)
        .isTrue();
    assertThat(ended)
        .isTrue();
    assertThat(refused.get())
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasMessageContaining("while warden waited for the macOS session root lock " + root.resolve(MacOsSessionRootLock.FILE_NAME));
    assertThat(flag.get())
        .isTrue();
  }

  @Test
  void releasedRootLockNoLongerVouchesForaSessionOpen() throws Exception {
    Path root = root();
    MacOsSessionRootLock lock = take(root, new StubDirectoryAcl(), SHORTEST_WAIT);
    MacOsSessionRootLock.Held held = lock.held();
    MacOsSessionRootLock.requireHeld(held, root);
    lock.release();

    assertThat(catchThrowable(() -> MacOsSessionRootLock.requireHeld(held, root)))
        .isInstanceOf(IllegalStateException.class);
  }

  private Path root() throws Exception {
    return Files.createDirectory(temporary.toRealPath()
        .resolve(LauncherSessionDirectory.NAME), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
  }

  private static MacOsSessionRootLock take(Path root, DirectoryAcl acl, Duration wait) {
    return MacOsSessionRootLock.take(root, acl, wait, () -> {});
  }

  private static final class ChangingAcl implements DirectoryAcl {

    private final Path lock;
    private final Optional<Path> movedTo;
    private volatile boolean changed;

    private ChangingAcl(Path lock, Optional<Path> movedTo) {
      this.lock = lock;
      this.movedTo = movedTo;
    }

    @Override
    public boolean hasEntries(Path directory) {
      if (directory.equals(lock) && !changed) {
        changed = true;
        try {
          if (movedTo.isPresent()) {
            Files.move(lock, movedTo.get());
            Files.createFile(lock, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
          } else {
            Files.delete(lock);
          }
        } catch (IOException failure) {
          throw new UncheckedIOException(failure);
        }
      }
      return false;
    }

    @Override
    public void removeInherited(Path directory) {
    }
  }
}
