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
import java.util.concurrent.TimeUnit;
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
  @ValueSource(strings = {"during-check", "during-monitor-handover", "between-open-and-ready", "after-sandbox-exec-start",
      "before-handover"})
  void interruptBeforeTheHandoverRefusesKeepsTheFlagAndLeavesNoSessionNorPayload(String point) throws Exception {
    Path parent = Files.createDirectory(scratch.resolve("launcher"))
        .toRealPath();
    Path work = Files.createDirectory(scratch.resolve("work"))
        .toRealPath();
    AtomicLong started = new AtomicLong(-1);
    Thread launching = Thread.currentThread();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(line -> {
      if (point.equals("before-handover") && line.startsWith("sandboxed process started")) {
        launching.interrupt();
      }
    }, parent, UnaryOperator.identity(), (command, directory, timeout) -> {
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
      Process process = OsSandboxedProcessLauncher.startProcess(request, command, proxyUrl, directory,
          point.equals("between-open-and-ready") ? root -> {
            enroll.accept(root);
            launching.interrupt();
          } : enroll);
      started.set(process.pid());
      if (point.equals("after-sandbox-exec-start")) {
        Thread.currentThread()
            .interrupt();
      }
      return process;
    }, new MacOsDirectoryAcl());

    Throwable refused = catchThrowable(() -> launcher.launch(SandboxLaunchRequest.command("/bin/sh", "-c",
            "echo ran > \"$0\"; /bin/sleep 30 & echo $! > \"$1.next\" && /bin/mv \"$1.next\" \"$1\"; wait",
            work.resolve("ran")
                .toString(), work.resolve("child.pid")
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
        .hasCauseInstanceOf(InterruptedException.class)
        .hasMessageEndingWith(mayRun(point)
            ? "so warden stopped the payload if it had started under its profile and released what the launch built"
            : "so warden released what the launch built and let no payload go");
    assertThat(kept)
        .isTrue();
    assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
        .isEmpty();
    assertThat(started.get() < 0 || ProcessHandle.of(started.get())
        .map(ProcessHandle::isAlive)
        .orElse(false))
        .isEqualTo(started.get() < 0);
    assertThat(mayRun(point) || !Files.exists(work.resolve("ran")))
        .isTrue();
    Path child = work.resolve("child.pid");
    if (Files.exists(child)) {
      assertThat(ProcessHandle.of(Long.parseLong(Files.readString(child)
              .strip()))
          .map(handle -> handle.onExit()
              .completeOnTimeout(handle, 5, TimeUnit.SECONDS)
              .join()
              .isAlive())
          .orElse(false))
          .isFalse();
    }
  }

  private static boolean mayRun(String point) {
    return List.of("between-open-and-ready", "after-sandbox-exec-start", "before-handover")
        .contains(point);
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
