package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BwrapSessionLockTest {

  private static final Duration PROBE_LIMIT = Duration.ofSeconds(60);
  private static final String STAT_HEAD = "4242 (a) name) ";
  private static final String STAT_MIDDLE = " 1 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 ";
  private static final String STAT_TAIL = " 1 1 1 1\n";

  @TempDir
  private Path sessions;

  private Path root() {
    return sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
  }

  @Test
  void secondClassLoadersAttemptLeavesTheOwnersLockHeld() throws Exception {
    Path root = root();
    BwrapSessionLock owner = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();

    try (URLClassLoader second = isolatedLoader()) {
      Method tryAcquire = second.loadClass(BwrapSessionLock.class.getName())
          .getDeclaredMethod("tryAcquire", Path.class);
      tryAcquire.setAccessible(true);

      assertThat(tryAcquire.invoke(null, root))
          .isEqualTo(Optional.empty());
    }

    assertThat(anotherJvmTrying(root))
        .contains("posixLockFree=false", "acquired=false");
    owner.close();
  }

  @Test
  void secondClassLoadersAttemptWaitsOnTheMonitorEveryLoaderShares() throws Exception {
    Path root = root();
    String monitorName = "dev.marcinromanowski.warden.session-lock:" + root;
    Object shared = monitorName.intern();

    try (URLClassLoader second = isolatedLoader()) {
      Method tryAcquire = second.loadClass(BwrapSessionLock.class.getName())
          .getDeclaredMethod("tryAcquire", Path.class);
      tryAcquire.setAccessible(true);
      List<Object> acquired = new CopyOnWriteArrayList<>();
      Thread attempt = new Thread(() -> {
        try {
          acquired.add(tryAcquire.invoke(null, root));
        } catch (ReflectiveOperationException failure) {
          acquired.add(failure);
        }
      });
      Thread.State whileHeld;
      synchronized (shared) {
        attempt.start();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (attempt.getState() != Thread.State.BLOCKED && attempt.isAlive() && System.nanoTime() < deadline) {
          Thread.sleep(5);
        }
        whileHeld = attempt.getState();
      }
      attempt.join(TimeUnit.SECONDS.toMillis(10));

      assertThat(whileHeld)
          .isEqualTo(Thread.State.BLOCKED);
      assertThat(acquired)
          .singleElement()
          .isInstanceOf(Optional.class);
      Optional<?> lock = (Optional<?>) acquired.getFirst();
      assertThat(lock)
          .isPresent();
      AutoCloseable acquiredLock = (AutoCloseable) lock.orElseThrow();
      acquiredLock.close();
    }
  }

  @Test
  void liveOwnerIsNeverTakenEvenWithItsPosixLockLost() throws Exception {
    Path root = root();
    final BwrapSessionLock owner = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    FileChannel.open(lockFile(root), Set.of(StandardOpenOption.WRITE))
        .close();

    assertThat(anotherJvmTrying(root))
        .contains("posixLockFree=true", "acquired=false");
    owner.close();
  }

  @Test
  void attemptOverlappingAnOwnerWhoseRecordWentLeavesTheOwnersLockHeld() throws Exception {
    Path root = root();
    final BwrapSessionLock owner = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    Files.delete(ownerFile(root));

    assertThat(catchThrowable(() -> BwrapSessionLock.tryAcquire(root)))
        .isInstanceOf(OverlappingFileLockException.class);
    assertThat(anotherJvmTrying(root))
        .contains("posixLockFree=false", "acquired=false");
    owner.close();
  }

  @Test
  void secondAttemptInTheSameLoaderIsRefusedAndClosingMakesItFree() throws Exception {
    Path root = root();
    BwrapSessionLock owner = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();

    assertThat(BwrapSessionLock.tryAcquire(root))
        .isEmpty();
    owner.close();

    Optional<BwrapSessionLock> again = BwrapSessionLock.tryAcquire(root);
    assertThat(again)
        .isPresent();
    again.orElseThrow()
        .close();
  }

  @Test
  void ownerRecordNamesThisJvmAndOnlyItsOwnerCanReadIt() throws Exception {
    Path root = root();
    try (BwrapSessionLock owner = BwrapSessionLock.tryAcquire(root)
        .orElseThrow()) {
      assertThat(Files.readString(ownerFile(root)))
          .startsWith(ProcessHandle.current()
              .pid() + " ");
      assertThat(Files.getPosixFilePermissions(ownerFile(root)))
          .isEqualTo(PosixFilePermissions.fromString("rw-------"));
      assertThat(owner.root())
          .isEqualTo(root);
    }
  }

  @Test
  void ownerRecordOfExitedProcessIsTakenOver() throws Exception {
    Process exited = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    long pid = exited.pid();
    exited.waitFor();
    Path root = root();
    Files.writeString(ownerFile(root), pid + " 1");

    Optional<BwrapSessionLock> taken = BwrapSessionLock.tryAcquire(root);

    assertThat(taken)
        .isPresent();
    assertThat(Files.readString(ownerFile(root)))
        .startsWith(ProcessHandle.current()
            .pid() + " ");
    taken.orElseThrow()
        .close();
  }

  @Test
  void ownerRecordOfLiveProcessIsNeverTakenOverWhenNoStartCouldBeRead() throws Exception {
    Path root = root();
    Process alive = TestProcesses.start(List.of("/bin/sleep", "30"));
    try {
      Files.writeString(ownerFile(root), alive.pid() + " unknown");

      assertThat(BwrapSessionLock.tryAcquire(root, sessions.resolve("no-proc")))
          .isEmpty();
    } finally {
      alive.destroyForcibly();
    }
  }

  @Test
  void ownerRecordIsReadAgainstTheProcessStartTimeAndState() throws Exception {
    Path proc = fakeStat(4242, "S", "777");
    assertThat(new SessionOwner(4242, "777").isAlive(proc))
        .isTrue();
    assertThat(new SessionOwner(4242, "778").isAlive(proc))
        .isFalse();
    assertThat(new SessionOwner(4242, "unknown").isAlive(proc))
        .isTrue();
    assertThat(new SessionOwner(4242, "777").isAlive(fakeStat(4242, "Z", "777")))
        .isFalse();
    assertThat(new SessionOwner(4242, "777").isAlive(fakeStat(4242, "X", "777")))
        .isFalse();
  }

  @Test
  void ownerOfThisJvmCarriesItsStartWhereProcHasOne() throws Exception {
    long own = ProcessHandle.current()
        .pid();
    Path proc = fakeStat(own, "R", "4711");

    assertThat(SessionOwner.ofThisJvm(proc))
        .isEqualTo(new SessionOwner(own, "4711"));
    assertThat(SessionOwner.ofThisJvm(sessions.resolve("no-proc")))
        .isEqualTo(new SessionOwner(own, "unknown"));
  }

  @Test
  void unreadableOwnerRecordIsFailureThatLeavesTheSessionAlone() throws Exception {
    Path root = root();
    Files.writeString(ownerFile(root), "not a record");

    assertThat(catchThrowable(() -> BwrapSessionLock.tryAcquire(root)))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("not a record")
        .hasMessageContaining(String.valueOf(ownerFile(root)));
    assertThat(Files.exists(lockFile(root)))
        .isFalse();
  }

  @Test
  void lockFileIsStillThereWhenTheLockIsReleased() throws Exception {
    Path root = root();
    Files.createFile(lockFile(root));
    List<Boolean> thereAtRelease = new ArrayList<>();
    try (FileChannel channel = FileChannel.open(lockFile(root), Set.of(StandardOpenOption.WRITE))) {
      FileLock recording = new FileLock(channel, 0, Long.MAX_VALUE, false) {
        @Override
        public boolean isValid() {
          return true;
        }

        @Override
        public void release() {
          thereAtRelease.add(Files.exists(lockFile(root)));
        }
      };

      new BwrapSessionLock(root, channel, recording)
          .close();
    }

    assertThat(thereAtRelease)
        .containsExactly(true);
    assertThat(lockFile(root))
        .doesNotExist();
  }

  @Test
  void closingLeavesNeitherLockNorOwnerFileWhetherTheDirectoryStaysOrNot() throws Exception {
    Path kept = root();
    Files.createDirectory(kept);
    Path gone = root();

    BwrapSessionLock.tryAcquire(kept)
        .orElseThrow()
        .close();
    BwrapSessionLock.tryAcquire(gone)
        .orElseThrow()
        .close();

    assertThat(List.of(lockFile(kept), lockFile(gone), ownerFile(kept), ownerFile(gone)))
        .allSatisfy(file -> assertThat(file)
            .doesNotExist());
    assertThat(kept)
        .isDirectory();
  }

  private Path fakeStat(long pid, String state, String start) throws IOException {
    Path proc = Files.createTempDirectory(sessions, "proc");
    Path entry = Files.createDirectories(proc.resolve(String.valueOf(pid)));
    Files.writeString(entry.resolve("stat"), STAT_HEAD + state + STAT_MIDDLE + start + STAT_TAIL);
    return proc;
  }

  private static URLClassLoader isolatedLoader() throws IOException {
    List<URL> urls = new ArrayList<>();
    for (String entry : System.getProperty("java.class.path")
        .split(File.pathSeparator)) {
      urls.add(Path.of(entry)
          .toUri()
          .toURL());
    }
    return new URLClassLoader(urls.toArray(URL[]::new), ClassLoader.getPlatformClassLoader());
  }

  private static String anotherJvmTrying(Path root) throws IOException {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), SessionLockProbe.class.getName(), root.toString());
    return TestProcesses.completed(TestProcesses.start(command, root.getParent(), Map.of()), PROBE_LIMIT, command)
        .output();
  }

  private static Path lockFile(Path root) {
    return root.resolveSibling(root.getFileName() + ".lock");
  }

  private static Path ownerFile(Path root) {
    return root.resolveSibling(root.getFileName() + ".owner");
  }
}
