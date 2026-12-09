package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class LinuxLaunchInterruptEnforcementTest {

  private static final Duration INTERRUPT_AFTER = Duration.ofMillis(300);
  private static final long LOAD_POLL_NANOS = 200_000;
  private static final Duration REFUSED_WITHIN = Duration.ofSeconds(5);
  private static final Duration RELEASED_WITHIN = Duration.ofSeconds(15);
  private static final Duration NEVER_LABELLED_BOUND = Duration.ofSeconds(10);
  private static final Path POLICY_PROFILES = Path.of("/sys/kernel/security/apparmor/policy/profiles");

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(false);
  }

  @Test
  void interruptWhileTheSessionsStartIsBlockedRefusesAtOnceKeepsTheFlagAndReleasesTheSessionOnceThatStartEnds() throws Exception {
    Path root = root("start");
    Path log = root.resolveSibling("start.fifo");
    TestProcesses.run(List.of("/usr/bin/mkfifo", log.toString()));
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(_ -> interruptThisThreadAfter(INTERRUPT_AFTER));
    long began = System.nanoTime();
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(request(root, log)));
    Duration took = Duration.ofNanos(System.nanoTime() - began);
    boolean kept = Thread.interrupted();
    try (FileInputStream opened = new FileInputStream(log.toFile())) {
      System.out.println("OBSERVED took " + took.toMillis() + " ms, the log's reader opened " + opened.getFD()
          .valid() + ", " + refused);
    }
    await(() -> !sessionEntries()
        .contains(host.sessionId()));

    assertRefusedAsInterrupted(refused, kept, took);
    assertThat(LinuxSessionState.sessionEntries())
        .doesNotContain(host.sessionId());
    assertThat(profilesOf(host.sessionId()))
        .isEmpty();
    assertThat(root.resolve("ran"))
        .doesNotExist();
  }

  @Test
  void interruptWhileTheCaptureWaitsForAnInitRefusesAtOnceEndsTheOuterKeepsTheFlagAndLeavesNoSession() throws Exception {
    Path root = root("capture");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> interruptThisThreadAfter(INTERRUPT_AFTER))
        .startingThrough(_ -> List.of("/bin/sleep", "30"));
    long began = System.nanoTime();
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(request(root, root.resolveSibling("capture.log"),
        SandboxTimeouts.defaults()
            .withPayloadStart(NEVER_LABELLED_BOUND))));
    Duration took = Duration.ofNanos(System.nanoTime() - began);
    boolean kept = Thread.interrupted();
    System.out.println("OBSERVED took " + took.toMillis() + " ms " + refused);

    assertRefusedAsInterrupted(refused, kept, took);
    assertThat(took)
        .isLessThan(NEVER_LABELLED_BOUND);
    assertThat(host.outer()
        .isAlive())
        .isFalse();
    assertThat(LinuxSessionState.sessionEntries())
        .doesNotContain(host.sessionId());
    assertThat(profilesOf(host.sessionId()))
        .isEmpty();
  }

  @Test
  void interruptWhileTheSudoLoadIsWaitedForLetsTheLoadEndThenRefusesUnloadsAtOnceAndKeepsTheFlag() throws Exception {
    Path root = root("load");
    AtomicReference<String> landed = new AtomicReference<>("never");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {})
        .loadingAfter(() -> interruptOnceTheLoadRuns(Thread.currentThread(), landed));
    long began = System.nanoTime();
    Throwable refused = catchThrowable(() -> launcher(host)
        .launch(request(root, root.resolveSibling("load.log"))));
    Duration took = Duration.ofNanos(System.nanoTime() - began);
    boolean kept = Thread.interrupted();
    System.out.println("OBSERVED took " + took.toMillis() + " ms, the interrupt landed " + landed.get() + ", " + refused);

    assertThat(landed.get())
        .isIn("while the load ran", "as the load ended");
    assertRefusedAsInterrupted(refused, kept, took);
    assertThat(host.outer())
        .isNull();
    assertThat(LinuxSessionState.sessionEntries())
        .doesNotContain(host.sessionId());
    assertThat(profilesOf(host.sessionId()))
        .isEmpty();
    assertThat(root.resolve("ran"))
        .doesNotExist();
  }

  private static void assertRefusedAsInterrupted(Throwable refused, boolean kept, Duration took) {
    assertThat(refused)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasCauseInstanceOf(InterruptedException.class)
        .hasMessageContaining("let no payload go");
    assertThat(kept)
        .isTrue();
    assertThat(took)
        .isLessThan(REFUSED_WITHIN.plus(INTERRUPT_AFTER));
  }

  private static SandboxLaunchRequest request(Path root, Path log) {
    return request(root, log, SandboxTimeouts.defaults());
  }

  private static SandboxLaunchRequest request(Path root, Path log, SandboxTimeouts timeouts) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > \"$0\"", root.resolve("ran")
            .toString())
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(log.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
        .timeouts(timeouts)
        .build();
  }

  private static void interruptOnceTheLoadRuns(Thread launching, AtomicReference<String> landed) {
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          long deadline = System.nanoTime() + REFUSED_WITHIN.toNanos();
          while (System.nanoTime() - deadline < 0) {
            Optional<ProcessHandle> load = ProcessHandle.current()
                .children()
                .filter(LinuxLaunchInterruptEnforcementTest::runsTheLoad)
                .findFirst();
            if (load.isPresent()) {
              boolean ranBefore = load.get()
                  .isAlive();
              launching.interrupt();
              boolean ranAfter = load.get()
                  .isAlive();
              landed.set(ranAfter ? "while the load ran" : ranBefore ? "as the load ended" : "after the load ended");
              return;
            }
            LockSupport.parkNanos(LOAD_POLL_NANOS);
          }
        });
  }

  private static boolean runsTheLoad(ProcessHandle child) {
    try {
      List<String> arguments = List.of(new String(Files.readAllBytes(Path.of("/proc", String.valueOf(child.pid()), "cmdline")),
          StandardCharsets.UTF_8)
          .split("\0"));
      return arguments.contains(AppArmorSessionPolicy.POLICY_HELPER.toString()) && arguments.contains("load");
    } catch (IOException gone) {
      return false;
    }
  }

  private static void interruptThisThreadAfter(Duration delay) {
    Thread launching = Thread.currentThread();
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          SandboxedPayloadRows.pause(delay);
          launching.interrupt();
        });
  }

  private static BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host);
  }

  private static List<String> sessionEntries() {
    try {
      return LinuxSessionState.sessionEntries();
    } catch (IOException unreadable) {
      throw new java.io.UncheckedIOException(unreadable);
    }
  }

  private static List<String> profilesOf(String sessionId) throws IOException {
    return LinuxSessionState.wardenProfiles(POLICY_PROFILES)
        .stream()
        .filter(profile -> profile.contains(sessionId))
        .toList();
  }

  private static void await(BooleanSupplier done) {
    long deadline = System.nanoTime() + RELEASED_WITHIN.toNanos();
    while (!done.getAsBoolean() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(50));
    }
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }
}
