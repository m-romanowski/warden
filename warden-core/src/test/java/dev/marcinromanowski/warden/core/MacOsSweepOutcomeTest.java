package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MacOsSweepOutcomeTest {

  @TempDir
  private Path temporary;

  @Test
  void anErrorDeletingOneDisownedTreeStillTriesTheNextAndIsThrownAtTheEnd() throws Exception {
    Path first = tree("ws-first");
    Path second = tree("ws-second");
    MacOsSweepOutcome outcome = new MacOsSweepOutcome(temporary);
    outcome.disowned(first);
    outcome.disowned(second);
    InternalError stopped = new InternalError("stopped in the first tree");
    List<String> lines = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> outcome.deleteDisowned(lines::add, path -> {
      if (path.startsWith(first)) {
        throw stopped;
      }
    }));

    assertThat(thrown)
        .isSameAs(stopped);
    assertThat(lines)
        .containsExactly("Cannot delete the directory of reclaimed macOS session ws-first: " + stopped);
    assertThat(first)
        .exists();
    assertThat(second)
        .doesNotExist();
  }

  private Path tree(String name) throws Exception {
    Path directory = Files.createDirectory(temporary.resolve(name));
    Files.writeString(directory.resolve("held"), "held");
    return directory;
  }
}
