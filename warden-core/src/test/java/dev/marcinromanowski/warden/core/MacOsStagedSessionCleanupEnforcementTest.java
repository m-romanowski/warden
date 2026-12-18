package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsStagedSessionCleanupEnforcementTest {

  @TempDir
  private Path temporary;

  @Test
  void stagedFileRenamedToTheRecordAfterTheSweepOpenedItKeepsTheSession() throws Exception {
    Path directory = TestSessionRoots.newSession(temporary.toRealPath(), new MacOsDirectoryAcl())
        .path();
    Files.createDirectory(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY), PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rwx------")));
    Path staged = Files.createFile(directory.resolve(MacOsSessionMetadata.STAGED_FILE_NAME), PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rw-------")));
    Path record = directory.resolve(MacOsSessionMetadata.FILE_NAME);
    final Object inode = Files.getAttribute(staged, "unix:ino", LinkOption.NOFOLLOW_LINKS);
    List<String> lines = new ArrayList<>();
    MacOsSessionRootLock lock = MacOsSessionRootLock.take(directory.getParent(), new MacOsDirectoryAcl(), Duration.ofSeconds(5),
        () -> {});
    try {
      MacOsSessionOwner.removeStagedOnly(lock.held(), directory, new MacOsDirectoryAcl(), lines::add, () -> {
        try {
          Files.move(staged, record, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException failure) {
          throw new UncheckedIOException(failure);
        }
      }, _ -> {});
    } finally {
      lock.release();
    }
    System.out.println("R12-1' renamed lines " + lines + " entries " + TestSessionRoots.entries(directory));

    assertThat(lines)
        .containsExactly("Kept macOS session " + directory.getFileName() + ", whose staged record was replaced or published after it"
            + " was opened");
    assertThat(Files.getAttribute(record, "unix:ino", LinkOption.NOFOLLOW_LINKS))
        .isEqualTo(inode);
    assertThat(TestLeases.answer(directory))
        .isEqualTo("ACQUIRED");
  }
}
