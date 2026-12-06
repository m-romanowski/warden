package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketMonitorLifetimeEnforcementTest {
  @TempDir
  Path temporary;

  @Test
  void probingTheDyingGroupNeverTurnsSuccessfulTerminationIntoTheCloseFailure() throws Exception {
    Path workspace = temporary.toRealPath();
    String script = "trap '(trap \"\" TERM; exec /bin/sleep 60) &' TERM\n"
        + "echo > ready\nwhile :; do /bin/sleep 0.005; done\n";
    for (int sample = 0; sample < 100; sample++) {
      Files.deleteIfExists(temporary.resolve("ready"));
      var request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
          .sandboxRoot(temporary)
          .workingDirectory(temporary.toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "termination race",
              AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
          .timeouts(SandboxTimeouts.defaults()
              .withGracefulShutdown(Duration.ofMillis(100)))
          .logFile(temporary.resolve("race.log")
              .toFile())
          .build();
      try (var process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
          .launch(request)) {
        await(temporary.resolve("ready"));
        process.close();
        assertThat(process.isAlive())
            .isFalse();
      }
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"close", "refused"})
  void theObservedEscapedChildIsForcedEvenWhenOnlyZombiesRemainInTheGroup(String release) throws Exception {
    String script =
        """
        import os,pathlib,signal,sys,time
        root=pathlib.Path(sys.argv[1])
        detached=root/'detached'
        ready=root/'ready'
        zombie_only=root/'zombie-only'
        child_pid=root/'child.pid'
        original_group=os.getpgrp()
        child=os.fork()
        if not child:
            def detach(*args):
                zombie=os.fork()
                if not zombie:os._exit(0)
                os.setsid()
                signal.signal(signal.SIGTERM,signal.SIG_IGN)
                detached.write_text(str(os.getpid()))
            signal.signal(signal.SIGTERM,detach)
            os.killpg(original_group,0)
            ready.touch()
            while True:
                if detached.exists():
                    try:os.killpg(original_group,0)
                    except PermissionError:zombie_only.touch()
                time.sleep(.005)
        child_pid.write_text(str(child))
        while True:time.sleep(.01)
        """;
    RuntimeException primary = new IllegalStateException("refused after startup");
    var request = SandboxLaunchRequest.command("/opt/homebrew/bin/python3", "-I", "-c", script, temporary.toString())
        .sandboxRoot(temporary)
        .filesystemRule(FilesystemRule.allow(RulePath.tree(Path.of("/")), "lifetime control", AccessKind.READ,
            AccessKind.WRITE, AccessKind.EXECUTE))
        .timeouts(SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofSeconds(1)))
        .logFile(temporary.resolve("lifetime.log")
        .toFile())
        .build();
    long[] root = {0};
    var launcher = MacOsLaunchers.of(message -> {
      if (message.startsWith("sandboxed process started")) {
        root[0] = Long.parseLong(message.substring(message.lastIndexOf('=') + 1));
        await(temporary.resolve("ready"));
        if (release.equals("refused")) {
          throw primary;
        }
      }
    }, temporary, java.util.function.UnaryOperator.identity(), SeatbeltProfileValidator::verify,
        (supplied, wrapped, port, directory, enroll) ->
            OsSandboxedProcessLauncher.startProcess(supplied, supplied.command(), port, directory, enroll), new MacOsDirectoryAcl());
    try {
      if (release.equals("refused")) {
        assertThat(catchThrowable(() -> launcher.launch(request)))
            .isSameAs(primary);
        assertThat(primary.getSuppressed())
            .isEmpty();
      } else {
        try (var process = launcher.launch(request)) {
          await(temporary.resolve("ready"));
          assertThat(process.isAlive())
              .isTrue();
        }
      }
      assertThat(temporary.resolve("detached"))
          .exists();
      assertThat(temporary.resolve("zombie-only"))
          .exists();
      long child = Long.parseLong(Files.readString(temporary.resolve("child.pid")));
      assertThat(ProcessHandle.of(child)
          .map(ProcessHandle::isAlive)
          .orElse(false))
          .isFalse();
      assertThat(ProcessHandle.of(root[0])
          .map(ProcessHandle::isAlive)
          .orElse(false))
          .isFalse();
    } finally {
      if (Files.exists(temporary.resolve("child.pid"))) {
        ProcessHandle.of(Long.parseLong(Files.readString(temporary.resolve("child.pid"))))
            .ifPresent(ProcessHandle::destroyForcibly);
      }
      if (root[0] > 0) {
        ProcessHandle.of(root[0])
            .ifPresent(ProcessHandle::destroyForcibly);
      }
    }
  }

  @Test
  void reusingTheReapedPayloadPidDoesNotAuthorizeAnySignalToTheNewGroup() throws Exception {
    Path release = temporary.resolve("release");
    String payloadScript = "setpgrp(0,0) or die $!; while (!-f $ARGV[0]) { select(undef,undef,undef,.005); }";
    Process payload = TestProcesses.start(List.of("/usr/bin/perl", "-e", payloadScript, release.toString()));
    long target = payload.pid();
    var originalBirth = payload.toHandle()
        .info()
        .startInstant()
        .orElseThrow();
    List<String> signals = new java.util.ArrayList<>();
    MacOsSessionProcess session = new MacOsSessionProcess(payload, signal -> {
      signals.add(signal);
      try {
        return TestProcesses.run(List.of("/bin/kill", signal, "--", "-" + target))
            .exitCode() == 0;
      } catch (java.io.IOException failure) {
        throw new java.io.UncheckedIOException(failure);
      }
    });
    Files.createFile(release);
    assertThat(payload.waitFor(5, TimeUnit.SECONDS))
        .isTrue();
    Path ready = temporary.resolve("decoy");
    String cycler =
        """
        use POSIX ();
        my ($target, $ready) = @ARGV;
        for my $count (1..400000) {
          my $pid=fork(); die $! unless defined($pid);
          if (!$pid) {
            if ($$ == $target) {
              setpgrp(0,0) or POSIX::_exit(2);
              open(STDIN,'<','/dev/null'); open(STDOUT,'>','/dev/null'); open(STDERR,'>','/dev/null');
              open(my $f,'>',$ready) or POSIX::_exit(3); print $f "$$ $count\n"; close($f);
              sleep 120;
            }
            POSIX::_exit(0);
          }
          if ($pid == $target) { print "FOUND $count\n"; exit 0; }
          waitpid($pid,0);
        }
        die 'Could not reuse the pid';
        """;
    Process cycling = TestProcesses.start(List.of("/usr/bin/perl", "-e", cycler, Long.toString(target), ready.toString()),
        temporary, Map.of());
    ProcessHandle decoy = null;
    try {
      assertThat(cycling.waitFor(240, TimeUnit.SECONDS))
          .isTrue();
      assertThat(cycling.exitValue())
          .isZero();
      await(ready);
      decoy = ProcessHandle.of(target)
          .orElseThrow();
      assertThat(decoy.info()
          .startInstant())
          .isNotEqualTo(java.util.Optional.of(originalBirth));
      assertThat(TestProcesses.run(List.of("/bin/kill", "-0", "--", "-" + target))
          .exitCode())
          .isZero();
      assertThat(session.signalGroup("-KILL"))
          .isFalse();
      SessionProcessTermination.stop(session, Duration.ofMillis(50));
      assertThat(signals)
          .isEmpty();
      assertThat(decoy.isAlive())
          .isTrue();
      System.out.println("REUSED " + Files.readString(ready)
          .strip());
    } finally {
      cycling.destroyForcibly();
      payload.destroyForcibly();
      if (decoy != null) {
        decoy.destroyForcibly();
      } else if (Files.exists(ready)) {
        ProcessHandle.of(target)
            .ifPresent(ProcessHandle::destroyForcibly);
      }
    }
  }

  private static void await(Path path) {
    long deadline = System.nanoTime() + Duration.ofSeconds(5)
        .toNanos();
    while (!Files.exists(path) && System.nanoTime() < deadline) {
      try {
        Thread.sleep(5);
      } catch (InterruptedException failure) {
        Thread.currentThread()
            .interrupt();
        throw new AssertionError(failure);
      }
    }
    assertThat(path)
        .exists();
  }
}
