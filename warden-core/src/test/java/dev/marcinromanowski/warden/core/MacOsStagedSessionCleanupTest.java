package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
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
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsStagedSessionCleanupTest {

  private static final String STAGED = MacOsSessionMetadata.STAGED_FILE_NAME;
  private static final String RECORD = MacOsSessionMetadata.FILE_NAME;
  private static final Duration SHORTEST = Duration.ofSeconds(1);

  @TempDir
  private Path temporary;

  @ParameterizedTest
  @ValueSource(strings = {"left unheld", "an entry vanishing during the walk", "held by another open",
      "replaced after the open", "published after the open", "renamed to the record after the open", "failing its verify",
      "unreadable"})
  void stagedOnlySessionIsRemovedOnlyWhileItsStagedFileIsTheOneItLockedAndStillUnpublished(String state) throws Exception {
    Path directory = staged();
    String name = directory.getFileName()
        .toString();
    StubDirectoryAcl acl = new StubDirectoryAcl();
    List<String> lines = new ArrayList<>();
    List<MacOsSessionLease> held = new ArrayList<>();
    Runnable afterTheOpen = () -> {};
    Consumer<Path> beforeEachDelete = _ -> {};
    switch (state) {
      case "left unheld" -> {
      }
      case "an entry vanishing during the walk" -> beforeEachDelete = entry -> {
        if (entry.getFileName()
            .toString()
            .equals(STAGED)) {
          delete(entry);
        }
      };
      case "held by another open" -> held.add(acquired(directory));
      case "replaced after the open" -> afterTheOpen = () -> replaceStaged(directory);
      case "published after the open" -> afterTheOpen = () -> create(directory.resolve(RECORD));
      case "renamed to the record after the open" -> afterTheOpen = () -> move(directory.resolve(STAGED), directory.resolve(RECORD));
      case "failing its verify" -> acl.entries.add(directory);
      case "unreadable" -> Files.setPosixFilePermissions(directory.resolve(STAGED), Set.of());
      default -> throw new IllegalArgumentException(state);
    }
    MacOsSessionRootLock lock = MacOsSessionRootLock.take(directory.getParent(), acl, SHORTEST, () -> {});
    try {
      MacOsSessionOwner.removeStagedOnly(lock.held(), directory, acl, lines::add, afterTheOpen, beforeEachDelete);
    } finally {
      lock.release();
      held.forEach(MacOsSessionLease::release);
      if (Files.exists(directory.resolve(STAGED), LinkOption.NOFOLLOW_LINKS)) {
        Files.setPosixFilePermissions(directory.resolve(STAGED), PosixFilePermissions.fromString("rw-------"));
      }
    }

    assertThat(lines)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith(switch (state) {
              case "left unheld", "an entry vanishing during the walk" -> "Removed the staged macOS session " + name
                  + ", which its creator left before publishing it";
              case "held by another open" -> "Kept macOS session " + name + ", whose staged record a process outside the session"
                  + " root lock holds";
              case "replaced after the open", "published after the open", "renamed to the record after the open" -> "Kept macOS session "
                  + name
                  + ", whose staged record was replaced or published after it was opened";
              case "failing its verify", "unreadable" -> "Cannot remove the staged macOS session " + name + ": ";
              default -> throw new IllegalArgumentException(state);
            }));
    assertThat(Files.exists(directory, LinkOption.NOFOLLOW_LINKS))
        .isEqualTo(!state.equals("left unheld") && !state.equals("an entry vanishing during the walk"));
  }

  @Test
  void phaseOneRemovesaStagedOnlySessionAndLeavesaSessionWithNoStagedFileUnlisted() throws Exception {
    Path staged = staged();
    final Path bare = TestSessionRoots.newSession(temporary, new StubDirectoryAcl())
        .path();
    List<String> lines = new ArrayList<>();

    TestSweeps.sweep(staged.getParent(), new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), () -> {
      throw new IllegalStateException("A staged session never opens the process table");
    }, Optional.of(temporary), UnaryOperator.identity()), SandboxTimeouts.defaults(), lines::add);

    assertThat(lines)
        .containsExactly("Removed the staged macOS session " + staged.getFileName() + ", which its creator left before publishing"
            + " it");
    assertThat(staged)
        .doesNotExist();
    assertThat(bare)
        .isDirectory();
  }

  private Path staged() throws IOException {
    Path directory = TestSessionRoots.newSession(temporary, new StubDirectoryAcl())
        .path();
    Files.createDirectory(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY), PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rwx------")));
    create(directory.resolve(STAGED));
    return directory;
  }

  private static MacOsSessionLease acquired(Path directory) throws IOException {
    if (MacOsSessionLease.acquire(directory, STAGED, CurrentPlatform.current(), () -> {})
        instanceof MacOsSessionLease.Acquired acquired) {
      return acquired.lease();
    }
    throw new IllegalStateException("the staged file of " + directory + " was not free");
  }

  private static void replaceStaged(Path directory) {
    try {
      Files.createLink(directory.resolve("opened"), directory.resolve(STAGED));
      Path other = directory.resolve("other");
      create(other);
      Files.move(other, directory.resolve(STAGED), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private static void create(Path file) {
    try {
      Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private static void move(Path from, Path to) {
    try {
      Files.move(from, to, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private static void delete(Path path) {
    try {
      Files.deleteIfExists(path);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }
}
