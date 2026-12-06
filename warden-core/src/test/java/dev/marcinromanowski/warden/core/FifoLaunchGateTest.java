package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FifoLaunchGateTest {

  private static final Duration LIMIT = Duration.ofSeconds(10);

  @TempDir
  private Path scratch;

  @Test
  void gateIsaFifoBesideTheToolsThatOnlyItsOwnerReadsAndWrites() throws IOException {
    try (FifoLaunchGate _ = FifoLaunchGate.createIn(scratch)) {
      Path gate = scratch.resolve(FifoLaunchGate.FILE_NAME);

      assertThat(Files.readAttributes(gate, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
          .isOther())
          .isTrue();
      assertThat(Files.getPosixFilePermissions(gate, LinkOption.NOFOLLOW_LINKS))
          .isEqualTo(PosixFilePermissions.fromString("rw-------"));
    }
  }

  @Test
  void gateThatCannotBeMadeRefusesTheLaunchNamingItsPath() throws IOException {
    Files.createFile(scratch.resolve(FifoLaunchGate.FILE_NAME));

    assertThatThrownBy(() -> FifoLaunchGate.createIn(scratch))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("The session's gate " + scratch.resolve(FifoLaunchGate.FILE_NAME) + " could not be made (")
        .hasMessageEndingWith("), so no sandbox is launched");
  }

  @Test
  void readerHoldingTheGateGetsTheOneByteAndThenItsEndAfterTheLaunchersReaderAndTheGatesPathAreGone() throws Exception {
    Path read = scratch.resolve("read");
    boolean named;
    try (FifoLaunchGate gate = FifoLaunchGate.createIn(scratch)) {
      final Process reader = reading(": > '" + scratch.resolve("open") + "'; /usr/bin/od -An -tx1 <&4 | /usr/bin/tr -d ' \\n' > '" + read
          + "'");
      awaitFile(scratch.resolve("open"));
      gate.dropTheLaunchersReader();
      named = Files.exists(scratch.resolve(FifoLaunchGate.FILE_NAME), LinkOption.NOFOLLOW_LINKS);
      gate.letGo();
      TestProcesses.completed(reader, LIMIT, List.of("reader"));
    }

    assertThat(named)
        .isFalse();
    assertThat(read)
        .hasContent("01");
  }

  @Test
  void gateClosedWithoutTheByteGivesItsReaderTheEndWithNoByte() throws Exception {
    Path read = scratch.resolve("read");
    try (FifoLaunchGate gate = FifoLaunchGate.createIn(scratch)) {
      Process reader = reading(": > '" + scratch.resolve("open") + "'; /usr/bin/wc -c <&4 | /usr/bin/tr -d ' ' > '" + read + "'");
      awaitFile(scratch.resolve("open"));
      gate.close();
      TestProcesses.completed(reader, LIMIT, List.of("reader"));
    }

    assertThat(read)
        .hasContent("0");
  }

  @Test
  void byteAfterTheLastReaderEndedFailsWithEpipeOnceTheLaunchersReaderIsDroppedAndIsTakenWhileItIsHeld() throws Exception {
    Throwable dropped;
    try (FifoLaunchGate gate = FifoLaunchGate.createIn(scratch)) {
      TestProcesses.completed(reading("exit 0"), LIMIT, List.of("reader"));
      gate.dropTheLaunchersReader();
      dropped = catchThrowable(gate::letGo);
    }
    Throwable held;
    try (FifoLaunchGate gate = FifoLaunchGate.createIn(scratch)) {
      TestProcesses.completed(reading("exit 0"), LIMIT, List.of("reader"));
      held = catchThrowable(gate::letGo);
    }

    assertThat(dropped)
        .isInstanceOf(IOException.class)
        .hasMessage("EPIPE (32)");
    assertThat(held)
        .isNull();
  }

  @Test
  void secondByteIsRefusedSinceTheFirstClosedTheWriter() throws Exception {
    try (FifoLaunchGate gate = FifoLaunchGate.createIn(scratch)) {
      gate.letGo();

      assertThatThrownBy(gate::letGo)
          .isInstanceOf(IOException.class)
          .hasMessage("the gate's writer is closed");
    }
  }

  private Process reading(String then) throws IOException {
    return TestProcesses.start(List.of("/bin/sh", "-c", "exec 4< \"$0\"; " + then, scratch.resolve(FifoLaunchGate.FILE_NAME)
        .toString()));
  }

  private static void awaitFile(Path file) {
    long deadline = System.nanoTime() + LIMIT.toNanos();
    while (!Files.exists(file) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
    }
  }
}
