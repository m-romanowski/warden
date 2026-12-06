package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltLaunchInterruptEnforcementTest {

  @TempDir
  private Path scratch;

  @ParameterizedTest
  @ValueSource(strings = {"during-check", "during-monitor-handover", "after-sandbox-exec-start"})
  void interruptBeforeTheHandoverRefusesKeepsTheFlagAndLeavesNoSessionNorPayload(String point) throws Exception {
    Path parent = Files.createDirectory(scratch.resolve("launcher"))
        .toRealPath();
    Path work = Files.createDirectory(scratch.resolve("work"))
        .toRealPath();
    AtomicLong started = new AtomicLong(-1);
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, parent, UnaryOperator.identity(), (command, directory, timeout) -> {
      if (point.equals("during-check")) {
        Thread.currentThread()
            .interrupt();
      }
      SeatbeltProfileValidator.verify(command, directory, timeout);
    }, (request, command, proxyUrl, directory, enroll) -> {
      if (point.equals("during-monitor-handover")) {
        Thread.currentThread()
            .interrupt();
      }
      Process process = OsSandboxedProcessLauncher.startProcess(request, command, proxyUrl, directory, enroll);
      started.set(process.pid());
      if (point.equals("after-sandbox-exec-start")) {
        Thread.currentThread()
            .interrupt();
      }
      return process;
    }, new MacOsDirectoryAcl());

    Throwable refused = catchThrowable(() -> launcher.launch(SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > \"$0\"; sleep 30",
            work.resolve("ran")
                .toString())
        .sandboxRoot(work)
        .workingDirectory(work.toFile())
        .logFile(work.resolve("payload.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(work), "work", AccessKind.READ, AccessKind.WRITE))
        .build()));
    boolean kept = Thread.interrupted();
    System.out.println("OBSERVED " + point + " " + refused + " started " + started.get());

    assertThat(refused)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasCauseInstanceOf(InterruptedException.class);
    assertThat(kept)
        .isTrue();
    assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
        .isEmpty();
    assertThat(started.get() < 0 || ProcessHandle.of(started.get())
        .map(ProcessHandle::isAlive)
        .orElse(false))
        .isEqualTo(started.get() < 0);
    assertThat(point.equals("after-sandbox-exec-start") || !Files.exists(work.resolve("ran")))
        .isTrue();
  }

  private static List<Path> children(Path directory) throws IOException {
    if (!Files.isDirectory(directory)) {
      return List.of();
    }
    try (Stream<Path> listed = Files.list(directory)) {
      return listed.toList();
    }
  }
}
