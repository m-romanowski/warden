package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.Arena;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.MAC)
class MacOsSessionLeaseTest {

  private static final String UNLINKED_BETWEEN_THE_OPEN_AND_THE_FLOCK = "record unlinked and released between the open and the flock";

  @TempDir
  private Path temporary;

  @Test
  void secondAcquireInThisJvmIsBusyAndLeavesTheFirstLockUntilItIsReleased() throws IOException {
    Path directory = withRecord();
    MacOsSessionLease first = TestLeases.acquired(directory);
    List<String> answers = new ArrayList<>();
    try {
      answers.add(TestLeases.answer(directory));
      answers.add(TestLeases.answer(directory));
    } finally {
      first.release();
    }
    answers.add(TestLeases.answer(directory));

    assertThat(answers)
        .containsExactly("BUSY", "BUSY", "ACQUIRED");
  }

  @ParameterizedTest
  @MethodSource("vanishesOnBothNames")
  void acquireAnswersGoneWhenTheRecordOrItsDirectoryVanishes(String vanish, String name) throws IOException {
    Path directory = withRecord(name);
    Path record = directory.resolve(name);
    List<String> observed = new ArrayList<>();
    try {
      vanishBefore(vanish, directory, record);
      if (vanish.equals(UNLINKED_BETWEEN_THE_OPEN_AND_THE_FLOCK)) {
        observed.addAll(answerAndFlockOwnDescription(directory, record));
      } else {
        observed.add(TestLeases.answer(directory, name));
      }
    } finally {
      Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString("rwx------"));
      if (Files.exists(record, LinkOption.NOFOLLOW_LINKS)) {
        Files.setPosixFilePermissions(record, PosixFilePermissions.fromString("rw-------"));
      }
    }
    observed.add(Files.exists(record, LinkOption.NOFOLLOW_LINKS) ? "record kept" : "record gone");

    assertThat(observed)
        .isEqualTo(switch (vanish) {
          case "nothing" -> List.of("ACQUIRED", "record kept");
          case "permission denied at the open" -> List.of("THROWN java.io.IOException: Cannot open macOS session ownership file "
              + record + ", errno 13", "record kept");
          case "permission denied at the real path" -> List.of("THROWN java.nio.file.AccessDeniedException: " + directory,
              "record kept");
          case "directory before the real path", "record before the open" -> List.of("GONE", "record gone");
          case UNLINKED_BETWEEN_THE_OPEN_AND_THE_FLOCK -> List.of("GONE", "flock after the answer 0", "record gone");
          default -> throw new IllegalArgumentException(vanish);
        });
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
    MacOsSessionLease lease = TestLeases.acquired(directory);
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
    MacOsSessionLease lease = TestLeases.acquired(withRecord());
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
    MacOsSessionLease lease = TestLeases.acquired(withRecord());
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
    return withRecord(MacOsSessionMetadata.FILE_NAME);
  }

  private Path withRecord(String name) throws IOException {
    Path directory = Files.createDirectory(temporary.resolve("session"))
        .toRealPath();
    MacOsSessionFile.create(directory.resolve(name));
    return directory;
  }

  private static Stream<Arguments> vanishesOnBothNames() {
    return Stream.of(MacOsSessionMetadata.FILE_NAME, MacOsSessionMetadata.STAGED_FILE_NAME)
        .flatMap(name -> Stream.of("nothing", "directory before the real path", "record before the open",
                UNLINKED_BETWEEN_THE_OPEN_AND_THE_FLOCK, "permission denied at the open", "permission denied at the real path")
            .map(vanish -> Arguments.of(vanish, name)));
  }

  private static void vanishBefore(String vanish, Path directory, Path record) throws IOException {
    switch (vanish) {
      case "nothing", UNLINKED_BETWEEN_THE_OPEN_AND_THE_FLOCK -> {
      }
      case "directory before the real path" -> {
        Files.delete(record);
        Files.delete(directory);
      }
      case "record before the open" -> Files.delete(record);
      case "permission denied at the open" -> Files.setPosixFilePermissions(record, Set.of());
      case "permission denied at the real path" -> Files.setPosixFilePermissions(directory.getParent(), Set.of());
      default -> throw new IllegalArgumentException(vanish);
    }
  }

  private static List<String> answerAndFlockOwnDescription(Path directory, Path record) throws IOException {
    try (Arena arena = Arena.ofConfined()) {
      int own = ErrnoCalls.call(MacOsLeaseCalls.OPEN, arena, () -> {}, arena.allocateFrom(record.toString()),
          MacOsSessionLease.O_RDWR | MacOsSessionLease.O_NOFOLLOW | MacOsSessionLease.O_CLOEXEC, 0);
      assertThat(own)
          .isGreaterThanOrEqualTo(0);
      try {
        String answer = TestLeases.answer(directory, record.getFileName()
            .toString(), unlinkAndRelease(directory, record));
        int locked = ErrnoCalls.call(MacOsLeaseCalls.FLOCK, arena, () -> {}, own, MacOsSessionLease.LOCK_EX
            | MacOsSessionLease.LOCK_NB);
        ErrnoCalls.call(MacOsLeaseCalls.FLOCK, arena, () -> {}, own, MacOsSessionLease.LOCK_UN);
        return List.of(answer, "flock after the answer " + (locked == 0 ? "0" : "errno " + -locked));
      } finally {
        ErrnoCalls.call(MacOsLeaseCalls.CLOSE, arena, () -> {}, own);
      }
    }
  }

  private static Runnable unlinkAndRelease(Path directory, Path record) throws IOException {
    MacOsSessionLease holder = TestLeases.acquired(directory, record.getFileName()
        .toString());
    return () -> {
      try {
        Files.delete(record);
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      } finally {
        holder.release();
      }
    };
  }
}
