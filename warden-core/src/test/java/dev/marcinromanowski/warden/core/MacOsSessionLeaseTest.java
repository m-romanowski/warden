package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MacOsSessionLeaseTest {

  @TempDir
  private Path temporary;

  @Test
  void secondAcquireInThisJvmIsBusyAndLeavesTheFirstLockUntilItIsReleased() throws IOException {
    Path directory = withRecord();
    MacOsSessionLease first = MacOsSessionLease.acquire(directory)
        .orElseThrow();
    List<Boolean> acquired = new ArrayList<>();
    try {
      acquired.add(MacOsSessionLease.acquire(directory)
          .isPresent());
      acquired.add(MacOsSessionLease.acquire(directory)
          .isPresent());
    } finally {
      first.release();
    }
    Optional<MacOsSessionLease> fresh = MacOsSessionLease.acquire(directory);
    acquired.add(fresh.isPresent());
    fresh.ifPresent(MacOsSessionLease::release);

    assertThat(acquired)
        .containsExactly(false, false, true);
  }

  @Test
  void recordThatIsNotPrivateIsRefusedAndItsLockIsLeftFree() throws IOException {
    Path directory = withRecord();
    Path record = directory.resolve(MacOsSessionMetadata.FILE_NAME);
    Files.setPosixFilePermissions(record, PosixFilePermissions.fromString("rw-r--r--"));

    assertThatThrownBy(() -> MacOsSessionLease.acquire(directory))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("private regular file");
    Files.setPosixFilePermissions(record, PosixFilePermissions.fromString("rw-------"));
    MacOsSessionLease lease = MacOsSessionLease.acquire(directory)
        .orElseThrow();
    lease.release();
  }

  @Test
  void recordThatIsSymbolicLinkIsRefusedByTheOpen() throws IOException {
    Path directory = Files.createDirectory(temporary.resolve("linked"));
    Path target = Files.createFile(temporary.resolve("target"), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(
        "rw-------")));
    Files.createSymbolicLink(directory.resolve(MacOsSessionMetadata.FILE_NAME), target);

    assertThatThrownBy(() -> MacOsSessionLease.acquire(directory))
        .isInstanceOf(IOException.class)
        .hasMessageEndingWith("errno 62");
  }

  @Test
  void readsWritesTruncatesAndSyncsThroughTheLockedDescriptor() throws IOException {
    MacOsSessionLease lease = MacOsSessionLease.acquire(withRecord())
        .orElseThrow();
    byte[] read = new byte[5];
    long sizeAfterWrite;
    long sizeAfterTruncate;
    try {
      lease.writeFully("abcdefgh".getBytes(StandardCharsets.UTF_8), 0);
      lease.force();
      sizeAfterWrite = lease.size();
      lease.readFully(read, 3);
      lease.truncate(2);
      sizeAfterTruncate = lease.size();
    } finally {
      lease.release();
    }

    assertThat(new String(read, StandardCharsets.UTF_8))
        .isEqualTo("defgh");
    assertThat(List.of(sizeAfterWrite, sizeAfterTruncate))
        .containsExactly(8L, 2L);
  }

  @Test
  void readPastTheEndIsTruncatedAndReleasedLeaseRefusesItsReadsAndReleasesOnce() throws IOException {
    MacOsSessionLease lease = MacOsSessionLease.acquire(withRecord())
        .orElseThrow();
    try {
      assertThatThrownBy(() -> lease.readFully(new byte[1], 0))
          .isInstanceOf(IOException.class)
          .hasMessageStartingWith("Truncated macOS session ownership file");
    } finally {
      lease.release();
    }
    lease.release();

    assertThat(lease.held())
        .isFalse();
    assertThatThrownBy(lease::size)
        .isInstanceOf(IOException.class)
        .hasMessageEndingWith("was released");
  }

  private Path withRecord() throws IOException {
    Path directory = Files.createDirectory(temporary.resolve("session"))
        .toRealPath();
    MacOsSessionFile.create(directory.resolve(MacOsSessionMetadata.FILE_NAME));
    return directory;
  }
}
