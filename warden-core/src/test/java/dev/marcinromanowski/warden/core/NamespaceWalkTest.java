package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class NamespaceWalkTest {

  private static final Duration LIMIT = Duration.ofSeconds(30);

  @TempDir
  private Path scratch;

  @Test
  void walkStartedAtaLinkDescendsIntoItsTargetButFollowsNoLinkBelowItAndSkipsProcSysAndDevAtItsTop() throws IOException {
    Path target = Files.createDirectories(scratch.resolve("target"));
    Object planted = fifoIn(Files.createDirectories(target.resolve("a")
        .resolve("b")));
    Path elsewhere = Files.createDirectories(scratch.resolve("elsewhere"));
    Object behindaLink = fifoIn(elsewhere);
    Files.createSymbolicLink(target.resolve("link"), elsewhere);
    Object inProc = fifoIn(Files.createDirectories(target.resolve("proc")));
    Object inSys = fifoIn(Files.createDirectories(target.resolve("sys")));
    Object inDev = fifoIn(Files.createDirectories(target.resolve("dev")));
    Path start = Files.createSymbolicLink(scratch.resolve("start"), target);

    NamespaceWalk walked = NamespaceWalk.over(start, List.of(planted, behindaLink, inProc, inSys, inDev), LIMIT);

    assertThat(walked.bounded())
        .isFalse();
    assertThat(walked.found())
        .containsExactly(planted);
    assertThat(walked.visited())
        .isEqualTo(4);
  }

  private static Object fifoIn(Path directory) throws IOException {
    FifoLaunchGate.createIn(directory)
        .close();
    return Files.readAttributes(directory.resolve(FifoLaunchGate.FILE_NAME), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
        .fileKey();
  }
}
