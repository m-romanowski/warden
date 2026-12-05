package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JvmNamedFilesTest {

  private static final String PREFIX = ".warden-row-";
  private static final String SUFFIX = ".row";

  @TempDir
  private Path scratchParameter;

  @Test
  void sweepWhoseListingStopsRemovesTheGoneJvmsFilesItListedAndRefusesNothing() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Process ended = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    ended.waitFor();
    for (String random : List.of("1".repeat(32), "2".repeat(32))) {
      Files.writeString(scratch.resolve(PREFIX + ended.pid() + "-1-" + random + SUFFIX), "gone");
    }

    Throwable failed;
    try (SecureDirectoryStream<Path> handle = (SecureDirectoryStream<Path>) Files.newDirectoryStream(scratch)) {
      failed = catchThrowable(() -> JvmNamedFiles.sweepGone(HookedDirectoryStream.listingFailsAfter(handle, 1), PREFIX, SUFFIX));
    }

    assertThat(failed)
        .isNull();
    assertThat(namesIn(scratch))
        .hasSize(1);
  }

  private static List<String> namesIn(Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .toList();
    }
  }
}
