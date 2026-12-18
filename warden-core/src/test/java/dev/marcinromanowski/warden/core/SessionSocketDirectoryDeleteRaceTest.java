package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class SessionSocketDirectoryDeleteRaceTest {

  @TempDir
  private Path temporary;

  @Test
  void treeWhoseNextEntryAnotherSweepDeletesBeforeTheWalkReachesItCountsThatEntryAsDeleted() throws Exception {
    Path directory = TestSessionRoots.newSession(temporary.toRealPath(), new StubDirectoryAcl())
        .path();
    Path planted = Files.createDirectory(directory.resolve("planted"));
    List<Path> pair = List.of(Files.createFile(planted.resolve("first")), Files.createFile(planted.resolve("second")));
    List<Path> vanished = new CopyOnWriteArrayList<>();

    Throwable thrown = catchThrowable(() -> SessionSocketDirectory.deleteTree(directory, null, file -> {
      if (vanished.isEmpty() && pair.contains(file)) {
        Path other = pair.get(1 - pair.indexOf(file));
        delete(other);
        vanished.add(other);
      }
    }));
    System.out.println("DELETE RACE vanished " + vanished + " thrown " + thrown);

    assertThat(vanished)
        .hasSize(1);
    assertThat(thrown)
        .isNull();
    assertThat(Files.exists(directory, LinkOption.NOFOLLOW_LINKS))
        .isFalse();
  }

  private static void delete(Path file) {
    try {
      Files.delete(file);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }
}
