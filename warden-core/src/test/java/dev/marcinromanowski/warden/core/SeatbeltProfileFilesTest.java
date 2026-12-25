package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SeatbeltProfileFilesTest {

  private static final String RANDOM = "0".repeat(32);

  @Test
  void ofThisJvmInListsTheNamesWardenGivesInThisJvmAndNoneOfAnotherJvmOrProgram(@TempDir Path directory) throws IOException {
    long pid = ProcessHandle.current()
        .pid();
    long other = pid + 1;
    List<String> own = List.of(SeatbeltProfileFile.NAME_PREFIX + "501-" + pid + "-17-" + RANDOM + ".sb",
        LaunchingUser.PROBE_PREFIX + pid + "-17-" + RANDOM);
    List<String> foreign = List.of(SeatbeltProfileFile.NAME_PREFIX + "501-" + other + "-17-" + RANDOM + ".sb",
        SeatbeltProfileFile.NAME_PREFIX + pid + "-" + other + "-17-" + RANDOM + ".sb", LaunchingUser.PROBE_PREFIX + other + "-17-" + RANDOM,
        LaunchingUser.PROBE_PREFIX + RANDOM, "other-program-" + pid + "-17-" + RANDOM);
    for (String name : own) {
      Files.createFile(directory.resolve(name));
    }
    for (String name : foreign) {
      Files.createFile(directory.resolve(name));
    }

    assertThat(SeatbeltProfileFiles.ofThisJvmIn(directory))
        .containsExactlyInAnyOrderElementsOf(own);
  }
}
