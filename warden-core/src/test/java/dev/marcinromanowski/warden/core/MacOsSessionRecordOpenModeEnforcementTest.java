package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionRecordOpenModeEnforcementTest {

  private static final List<String> MODES = List.of("O_EVTONLY", "O_RDONLY", "O_WRONLY", "O_RDWR", "O_SYMLINK");
  private static final Pattern MODE_LINE =
      Pattern.compile("MODE (O_[A-Z]+) open (?:fd \\d+ flock (?:0|errno \\d+)|errno \\d+ flock -)");
  private static final Pattern LOCKED = Pattern.compile("MODE O_[A-Z]+ open fd \\d+ flock 0");
  private static final String DONE = "MODES DONE";
  private static final Duration PAYLOAD_LIMIT = Duration.ofSeconds(30);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  private static final String OPEN_EVERY_MODE =
      """
      $| = 1;
      my ($target) = @ARGV;
      my $deadline = time + 30;
      until (-e $target) { die "no target\\n" if time > $deadline; select(undef, undef, undef, 0.01); }
      open(my $t, '<', $target) or die "target $!\\n";
      my $path = <$t>;
      chomp $path;
      close $t;
      for my $m (['O_EVTONLY', 0x8000], ['O_RDONLY', 0x0], ['O_WRONLY', 0x1], ['O_RDWR', 0x2], ['O_SYMLINK', 0x200000]) {
        my $fh;
        if (sysopen($fh, $path, $m->[1])) {
          my $fd = fileno($fh);
          my $lock = flock($fh, LOCK_EX | LOCK_NB) ? 'flock 0' : 'flock errno ' . ($! + 0);
          print "MODE $m->[0] open fd $fd $lock\\n";
          close $fh;
        } else {
          print "MODE $m->[0] open errno " . ($! + 0) . " flock -\\n";
        }
      }
      print "MODES DONE\\n";
      """;
  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(200));

  private final List<String> diagnostics = new CopyOnWriteArrayList<>();

  @TempDir
  private Path temporary;

  @Test
  void payloadUnderTheSessionProfilePrintsTheOpenAndFlockOfEveryModeOnTheRecordAndTheUnsandboxedCopyLocks()
      throws Exception {
    Path workspace = temporary.toRealPath();
    Path root = Files.createDirectory(workspace.resolve("sessions"));
    Path target = workspace.resolve("record-path");
    Path log = workspace.resolve("open-modes.log");
    SandboxedProcess process = MacOsLaunchers.withPayloadEnds(diagnostics::add, root, UnaryOperator.identity())
        .launch(SandboxLaunchRequest.command("/usr/bin/perl", "-MFcntl=:flock", "-e", OPEN_EVERY_MODE, target.toString())
            .sandboxRoot(workspace)
            .workingDirectory(workspace.toFile())
            .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "open mode row", AccessKind.READ, AccessKind.WRITE,
                AccessKind.EXECUTE))
            .timeouts(TIMEOUTS)
            .logFile(log.toFile())
            .build());
    long pid = process.pid();
    try {
      assertThat(pid)
          .isGreaterThan(1);
      Path record = onlySession(root)
          .resolve(MacOsSessionMetadata.FILE_NAME);
      publish(target, record);
      String written = awaitDone(log);
      List<String> sandboxed = modeLines(written);
      Path copy = copyWithTheSameOwnerAndMode(record, Files.createDirectory(workspace.resolve("control")));
      Path controlTarget = workspace.resolve("control-path");
      publish(controlTarget, copy);
      SandboxExecResult control = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e", OPEN_EVERY_MODE,
          controlTarget.toString()));
      List<String> unsandboxed = modeLines(control.output());
      System.out.println("RECORD OPEN MODES payload log\n" + written);
      System.out.println("RECORD OPEN MODES sandboxed " + sandboxed);
      System.out.println("RECORD OPEN MODES unsandboxed copy exit " + control.exitCode() + " " + unsandboxed);

      assertThat(sandboxed)
          .allMatch(line -> MODE_LINE.matcher(line)
              .matches())
          .extracting(MacOsSessionRecordOpenModeEnforcementTest::mode)
          .containsExactlyElementsOf(MODES);
      assertThat(control.exitCode())
          .isZero();
      assertThat(unsandboxed)
          .allMatch(line -> MODE_LINE.matcher(line)
              .matches())
          .extracting(MacOsSessionRecordOpenModeEnforcementTest::mode)
          .containsExactlyElementsOf(MODES);
      assertThat(unsandboxed)
          .anyMatch(line -> LOCKED.matcher(line)
              .matches());
    } finally {
      try {
        process.close();
      } finally {
        if (pid > 1 && process.isAlive()) {
          ProcessHandle.of(pid)
              .ifPresent(ProcessHandle::destroyForcibly);
        }
      }
    }
  }

  private static void publish(Path target, Path path) throws IOException {
    Path partial = target.resolveSibling(target.getFileName() + ".partial");
    Files.writeString(partial, path + "\n");
    Files.move(partial, target, StandardCopyOption.ATOMIC_MOVE);
  }

  private static Path copyWithTheSameOwnerAndMode(Path record, Path directory) throws IOException {
    Path copy = Files.copy(record, directory.resolve(MacOsSessionMetadata.FILE_NAME), StandardCopyOption.COPY_ATTRIBUTES);
    assertThat(Files.getOwner(copy))
        .isEqualTo(Files.getOwner(record));
    assertThat(Files.getPosixFilePermissions(copy))
        .isEqualTo(Files.getPosixFilePermissions(record));
    return copy;
  }

  private static String awaitDone(Path log) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PAYLOAD_LIMIT);
    while (deadline.ahead()) {
      if (Files.exists(log)) {
        String written = Files.readString(log);
        if (written.contains(DONE)) {
          return written;
        }
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return Files.exists(log) ? Files.readString(log) : "";
  }

  private static List<String> modeLines(String output) {
    return output.lines()
        .filter(line -> line.startsWith("MODE "))
        .toList();
  }

  private static String mode(String line) {
    return line.split(" ")[1];
  }

  private static Path onlySession(Path root) throws IOException {
    try (Stream<Path> entries = Files.list(root.resolve(LauncherSessionDirectory.NAME))) {
      List<Path> sessions = entries.filter(Files::isDirectory)
          .toList();
      assertThat(sessions)
          .hasSize(1);
      return sessions.getFirst();
    }
  }
}
