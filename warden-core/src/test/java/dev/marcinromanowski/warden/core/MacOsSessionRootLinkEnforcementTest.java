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
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionRootLinkEnforcementTest {

  private static final String PERL = "/usr/bin/perl";
  private static final List<String> OPERATIONS = List.of("link", "clone");
  private static final List<String> ROUTES = List.of("name", "symlink", "vol");
  private static final Pattern TARGET_LINE = Pattern.compile(
      "TARGET (\\S+) ROUTE (name|symlink|vol) OP (link|clone) errno (\\d+) links (\\S+) name (made|none)(.*)");
  private static final String DONE = "TARGETS DONE";
  private static final String WORKSPACE_CONTROL = "workspace-control";
  private static final Duration PAYLOAD_LIMIT = Duration.ofSeconds(30);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  private static final int OWNER_READ_WRITE = 0b110_000_000;
  private static final String LINK_EVERY_TARGET =
      """
      use strict;
      use warnings;
      use Fcntl qw(:flock O_RDONLY O_RDWR O_NONBLOCK);
      my ($targets, $out, $links) = @ARGV;
      my $deadline = time + 30;
      until (-e $targets) {
        die "no targets\\n" if time > $deadline;
        select(undef, undef, undef, 0.01);
      }
      open(my $list, '<', $targets) or die "targets: $!\\n";
      my @listed = <$list>;
      close($list);
      $| = 1;
      for my $line (@listed) {
        chomp($line);
        my ($label, $path) = split(/\\t/, $line, 2);
        my @source = lstat($path);
        my $vol = @source ? "/.vol/$source[0]/$source[1]" : "/.vol/unknown";
        my $symlink = "$links/$label";
        symlink($path, $symlink) or die "symlink $symlink: $!\\n";
        for my $route ("name", "symlink", "vol") {
          my $from = $route eq "vol" ? $vol : $route eq "symlink" ? $symlink : $path;
          for my $op ("link", "clone") {
            my $made = "$out/$op-$route-$label";
            my $result;
            if ($op eq "clone") {
              $result = syscall(462, -2, $from, -2, $made, 0);
            } elsif ($route eq "symlink") {
              $result = syscall(471, -2, $from, -2, $made, 0x40);
            } else {
              $result = link($from, $made) ? 0 : -1;
            }
            my $err = $result == 0 ? 0 : $! + 0;
            my @after = lstat($path);
            my $count = @after ? $after[3] : "errno-" . ($! + 0);
            my $name = (-e $made || -l $made) ? "made" : "none";
            my $answers = "";
            if ($name eq "made") {
              for my $mode (["O_RDONLY", O_RDONLY], ["O_RDWR", O_RDWR]) {
                my $handle;
                if (!sysopen($handle, $made, $mode->[1] | O_NONBLOCK)) {
                  $answers .= " $mode->[0] open errno " . ($! + 0);
                  next;
                }
                $answers .= flock($handle, LOCK_EX | LOCK_NB) ? " $mode->[0] flock 0" : " $mode->[0] flock errno " . ($! + 0);
                close($handle);
              }
            }
            print "TARGET $label ROUTE $route OP $op errno $err links $count name $name$answers\\n";
          }
        }
      }
      print "TARGETS DONE\\n";
      """;
  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(200));

  private final List<String> diagnostics = new CopyOnWriteArrayList<>();

  @TempDir
  private Path temporary;

  @Test
  void payloadLinksAndClonesNoFileOfTheSessionRootByAnyRouteWhileTheWorkspaceControlAndTheUnsandboxedControlDo() throws Exception {
    Path workspace = temporary.toRealPath();
    Path root = Files.createDirectory(workspace.resolve("sessions"));
    Path secondRoot = Files.createDirectory(workspace.resolve("second"));
    Path targets = workspace.resolve("targets");
    Path made = Files.createDirectory(workspace.resolve("made"));
    Path links = Files.createDirectory(workspace.resolve("links"));
    Path controlMade = Files.createDirectory(workspace.resolve("control-made"));
    Path controlLinks = Files.createDirectory(workspace.resolve("control-links"));
    Path log = workspace.resolve("links.log");
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.throughServices(diagnostics::add, OsSandboxedProcessLauncher::startProcess,
        new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open,
            Optional.of(root), profile -> profile)
            .portKeepers(TestPortKeepers::scripted));
    SandboxedProcess second = launcher.launch(SandboxLaunchRequest.command("/bin/sleep", "60")
        .sandboxRoot(secondRoot)
        .workingDirectory(secondRoot.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(secondRoot), "second session", AccessKind.READ, AccessKind.WRITE))
        .timeouts(TIMEOUTS)
        .logFile(workspace.resolve("second.log")
            .toFile())
        .build());
    long secondPid = second.pid();
    List<Path> standIns = new ArrayList<>();
    try {
      assertThat(secondPid)
          .isGreaterThan(1);
      Path secondDirectory = onlySession(root, Set.of());
      SandboxedProcess process = launcher.launch(SandboxLaunchRequest.command(PERL, "-e", LINK_EVERY_TARGET, targets.toString(),
              made.toString(), links.toString())
          .sandboxRoot(workspace)
          .workingDirectory(workspace.toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "link row", AccessKind.READ, AccessKind.WRITE,
              AccessKind.EXECUTE))
          .timeouts(TIMEOUTS)
          .logFile(log.toFile())
          .build());
      long pid = process.pid();
      try {
        assertThat(pid)
            .isGreaterThan(1);
        Path ownDirectory = onlySession(root, Set.of(secondDirectory));
        Path sessionRoot = root.resolve(LauncherSessionDirectory.NAME);
        Path staged = plant(secondDirectory.resolve(MacOsSessionMetadata.STAGED_FILE_NAME), standIns);
        Path fifo = controlFifo(secondDirectory, standIns);
        Map<String, Path> probed = new LinkedHashMap<>();
        probed.put("root-lock", sessionRoot.resolve(MacOsSessionRootLock.FILE_NAME));
        probed.put("second-record", secondDirectory.resolve(MacOsSessionMetadata.FILE_NAME));
        probed.put("second-staged", staged);
        probed.put("second-fifo", fifo);
        probed.put("own-record", ownDirectory.resolve(MacOsSessionMetadata.FILE_NAME));
        Map<String, Path> sandboxedTargets = new LinkedHashMap<>(probed);
        sandboxedTargets.put(WORKSPACE_CONTROL, plant(workspace.resolve(WORKSPACE_CONTROL), standIns));
        System.out.println("ROOT LINKS session root " + namesIn(sessionRoot) + " targets " + sandboxedTargets);
        publish(targets, sandboxedTargets);
        final String written = awaitDone(log);
        final List<String> sandboxed = targetLines(written);
        final List<String> madeBySandboxed = namesIn(made);
        standIns.addAll(0, entriesOf(made));
        standIns.addAll(0, entriesOf(links));
        Path controlTargets = workspace.resolve("control-targets");
        publish(controlTargets, probed);
        SandboxExecResult control = TestProcesses.run(List.of(PERL, "-e", LINK_EVERY_TARGET, controlTargets.toString(),
            controlMade.toString(), controlLinks.toString()));
        standIns.addAll(0, entriesOf(controlMade));
        standIns.addAll(0, entriesOf(controlLinks));
        final List<String> unsandboxed = targetLines(control.output());
        System.out.println("ROOT LINKS payload log\n" + written);
        System.out.println("ROOT LINKS made by the payload " + madeBySandboxed);
        System.out.println("ROOT LINKS unsandboxed exit " + control.exitCode() + "\n" + control.output());

        assertThat(written)
            .contains(DONE);
        for (String operation : OPERATIONS) {
          assertThat(outcome(sandboxed, WORKSPACE_CONTROL, "name", operation))
              .startsWith("errno 0 ");
        }
        for (String label : probed.keySet()) {
          for (String route : ROUTES) {
            for (String operation : OPERATIONS) {
              assertRefused(outcome(sandboxed, label, route, operation), outcome(unsandboxed, label, route, operation));
            }
          }
        }
        assertThat(madeBySandboxed)
            .isNotEmpty()
            .allSatisfy(name -> assertThat(name)
                .endsWith("-" + WORKSPACE_CONTROL));
        assertThat(control.exitCode())
            .isZero();
        for (String label : probed.keySet()) {
          for (String route : ROUTES) {
            assertThat(outcome(unsandboxed, label, route, "link"))
                .startsWith("errno 0 ");
          }
        }
        for (String label : List.of("root-lock", "second-record", "second-staged", "own-record")) {
          for (String route : ROUTES) {
            assertThat(outcome(unsandboxed, label, route, "clone"))
                .startsWith("errno 0 ");
          }
        }
      } finally {
        standIns.addAll(0, entriesOf(made));
        standIns.addAll(0, entriesOf(links));
        standIns.addAll(0, entriesOf(controlMade));
        standIns.addAll(0, entriesOf(controlLinks));
        removeStandInsThenClose(standIns, process, pid);
      }
    } finally {
      removeStandInsThenClose(standIns, second, secondPid);
    }
  }

  private static void assertRefused(String sandboxed, String unsandboxed) {
    assertThat(sandboxed)
        .doesNotStartWith("errno 0 ")
        .doesNotStartWith("no ")
        .contains(" name none");
    if (unsandboxed.startsWith("errno 0 ")) {
      assertThat(sandboxed)
          .startsWith("errno 1 ");
    }
  }

  private static Path plant(Path file, List<Path> standIns) throws IOException {
    Path planted = Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    standIns.add(planted);
    return planted;
  }

  private static Path controlFifo(Path directory, List<Path> standIns) {
    Path fifo = directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY)
        .resolve("m" + UUID.randomUUID()
            .toString()
            .replace("-", "")
            .substring(0, 15) + "-in");
    int made = FifoCalls.link()
        .mkfifo(fifo, OWNER_READ_WRITE);
    if (made == 0) {
      standIns.add(fifo);
    }
    assertThat(made)
        .isZero();
    return fifo;
  }

  private static List<Path> entriesOf(Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.toList();
    }
  }

  private static String outcome(List<String> lines, String label, String route, String operation) {
    for (String line : lines) {
      Matcher matched = TARGET_LINE.matcher(line);
      if (matched.matches() && matched.group(1)
          .equals(label) && matched.group(2)
          .equals(route) && matched.group(3)
          .equals(operation)) {
        return "errno " + matched.group(4) + " links " + matched.group(5) + " name " + matched.group(6) + matched.group(7);
      }
    }
    return "no " + route + " " + operation + " line for " + label;
  }

  private static List<String> namesIn(Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }

  private static void removeStandInsThenClose(List<Path> standIns, SandboxedProcess process, long pid) throws IOException {
    try {
      for (Path standIn : List.copyOf(standIns)) {
        Files.deleteIfExists(standIn);
        standIns.remove(standIn);
      }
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

  private static void publish(Path target, Map<String, Path> paths) throws IOException {
    Path partial = target.resolveSibling(target.getFileName() + ".partial");
    Files.writeString(partial, paths.entrySet()
        .stream()
        .map(entry -> entry.getKey() + "\t" + entry.getValue() + "\n")
        .collect(Collectors.joining()));
    Files.move(partial, target, StandardCopyOption.ATOMIC_MOVE);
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

  private static List<String> targetLines(String output) {
    return output.lines()
        .filter(line -> line.startsWith("TARGET "))
        .toList();
  }

  private static Path onlySession(Path root, Set<Path> known) throws IOException {
    try (Stream<Path> entries = Files.list(root.resolve(LauncherSessionDirectory.NAME))) {
      List<Path> sessions = entries.filter(entry -> Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS))
          .filter(entry -> !known.contains(entry))
          .toList();
      assertThat(sessions)
          .hasSize(1);
      return sessions.getFirst();
    }
  }
}
