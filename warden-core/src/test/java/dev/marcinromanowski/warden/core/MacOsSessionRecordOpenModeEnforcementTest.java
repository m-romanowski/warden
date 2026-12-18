package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Function;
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
class MacOsSessionRecordOpenModeEnforcementTest {

  private static final List<String> MODES = List.of("O_EVTONLY", "O_RDONLY", "O_WRONLY", "O_RDWR", "O_SYMLINK");
  private static final Pattern TARGET_LINE =
      Pattern.compile("TARGET (\\S+) MODE (O_[A-Z]+) open (fd \\d+ flock (?:0|errno \\d+)|errno \\d+ flock -)");
  private static final String REFUSED = "errno 1 flock -";
  private static final String DONE = "TARGETS DONE";
  private static final String ROOT_LOCK = MacOsSessionRootLock.FILE_NAME;
  private static final String ROOT_CONTROL = "root-control";
  private static final String WRITE_CONTROL = "write-control";
  private static final String LOCKED = "fd \\d+ flock 0";
  private static final Duration PAYLOAD_LIMIT = Duration.ofSeconds(30);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  private static final int OWNER_READ_WRITE = 0b110_000_000;
  private static final String OPEN_EVERY_MODE =
      """
      $| = 1;
      my ($targets) = @ARGV;
      my $deadline = time + 30;
      until (-e $targets) { die "no targets\\n" if time > $deadline; select(undef, undef, undef, 0.01); }
      open(my $t, '<', $targets) or die "targets $!\\n";
      my @targets = <$t>;
      close $t;
      for my $target (@targets) {
        chomp $target;
        my ($label, $path) = split(/\\t/, $target, 2);
        for my $m (['O_EVTONLY', 0x8000], ['O_RDONLY', 0x0], ['O_WRONLY', 0x1], ['O_RDWR', 0x2], ['O_SYMLINK', 0x200000]) {
          my $fh;
          if (sysopen($fh, $path, $m->[1] | 0x4)) {
            my $fd = fileno($fh);
            my $lock = flock($fh, LOCK_EX | LOCK_NB) ? 'flock 0' : 'flock errno ' . ($! + 0);
            print "TARGET $label MODE $m->[0] open fd $fd $lock\\n";
            close $fh;
          } else {
            print "TARGET $label MODE $m->[0] open errno " . ($! + 0) . " flock -\\n";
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
  void payloadOpensNoModeOfItsOwnOraSecondLiveSessionsRecordOrFifosAndTheUnsandboxedControlsOpenAndLock() throws Exception {
    Path workspace = temporary.toRealPath();
    Path root = Files.createDirectory(workspace.resolve("sessions"));
    Path secondRoot = Files.createDirectory(workspace.resolve("second"));
    Path targets = workspace.resolve("targets");
    Path log = workspace.resolve("open-modes.log");
    List<String> profiles = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.throughServices(diagnostics::add, OsSandboxedProcessLauncher::startProcess,
        new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open,
            Optional.of(root), profile -> {
              profiles.add(profile);
              return profile;
            })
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
      SandboxedProcess process = launcher.launch(SandboxLaunchRequest.command("/usr/bin/perl", "-MFcntl=:flock", "-e",
              OPEN_EVERY_MODE, targets.toString())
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
        Path ownDirectory = onlySession(root, Set.of(secondDirectory));
        final List<String> ownNames = namesIn(ownDirectory);
        controlFifos(ownDirectory, standIns);
        controlFifos(secondDirectory, standIns);
        Path staged = Files.createFile(secondDirectory.resolve(MacOsSessionMetadata.STAGED_FILE_NAME),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        standIns.add(staged);
        Map<String, Path> fifos = new LinkedHashMap<>();
        fifos.putAll(fifosIn(ownDirectory, "own-fifo"));
        fifos.putAll(fifosIn(secondDirectory, "second-fifo"));
        Map<String, Path> probed = new LinkedHashMap<>();
        probed.put("own-record", ownDirectory.resolve(MacOsSessionMetadata.FILE_NAME));
        probed.put("second-record", secondDirectory.resolve(MacOsSessionMetadata.FILE_NAME));
        probed.put("second-staged", staged);
        probed.putAll(fifos);
        System.out.println("RECORD OPEN MODES targets " + probed);
        publish(targets, probed);
        String written = awaitDone(log);
        final List<String> sandboxed = targetLines(written);
        Path copy = copyWithTheSameOwnerAndMode(probed.get("own-record"), Files.createDirectory(workspace.resolve("control")));
        Map<String, Path> controlled = new LinkedHashMap<>();
        controlled.put("own-copy", copy);
        controlled.put("own-record", probed.get("own-record"));
        controlled.put("second-record", probed.get("second-record"));
        controlled.put("second-staged", staged);
        controlled.putAll(fifos);
        Path controlTargets = workspace.resolve("control-targets");
        publish(controlTargets, controlled);
        SandboxExecResult control = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e", OPEN_EVERY_MODE,
            controlTargets.toString()));
        List<String> unsandboxed = targetLines(control.output());
        System.out.println("RECORD OPEN MODES own D " + ownNames);
        System.out.println("RECORD OPEN MODES payload log\n" + written);
        System.out.println("RECORD OPEN MODES unsandboxed exit " + control.exitCode() + "\n" + String.join("\n", unsandboxed));

        assertThat(ownNames)
            .contains(MacOsSessionMetadata.FILE_NAME)
            .doesNotContain(MacOsSessionMetadata.STAGED_FILE_NAME);
        assertThat(fifos)
            .hasSizeGreaterThanOrEqualTo(4);
        assertThat(sandboxed)
            .containsExactlyElementsOf(everyMode(probed.keySet(), REFUSED));
        assertThat(control.exitCode())
            .isZero();
        assertThat(outcomesOf(unsandboxed, "own-copy"))
            .hasSize(MODES.size())
            .allMatch(outcome -> outcome.startsWith("fd "))
            .anyMatch(outcome -> outcome.endsWith(" flock 0"));
        for (String live : List.of("own-record", "second-record")) {
          assertThat(outcomesOf(unsandboxed, live))
              .hasSize(MODES.size())
              .allMatch(outcome -> outcome.startsWith("fd "))
              .anyMatch(outcome -> outcome.endsWith(" flock errno 35"))
              .noneMatch(outcome -> outcome.endsWith(" flock 0"));
        }
        assertThat(outcomesOf(unsandboxed, "second-staged"))
            .hasSize(MODES.size())
            .allMatch(outcome -> outcome.startsWith("fd "));
        for (String fifo : fifos.keySet()) {
          assertThat(outcomesOf(unsandboxed, fifo))
              .hasSize(MODES.size())
              .anyMatch(outcome -> outcome.startsWith("fd "));
        }
      } finally {
        removeStandInsThenClose(standIns, process, pid);
      }
    } finally {
      removeStandInsThenClose(standIns, second, secondPid);
    }
  }

  @Test
  void payloadOpensNoModeOfaRootLockInTheSessionRootAndOpensAndLocksaNonMarkerFileThereWhileTheUnsandboxedControlLocks()
      throws Exception {
    rootLockRow("ROOT LOCK", _ -> List.of());
  }

  @Test
  void payloadOpensNoModeOfaRootLockEvenUnderaLiteralReadWriteGrantOnIt() throws Exception {
    rootLockRow("ROOT LOCK LITERAL", lock -> List.of(FilesystemRule.allow(RulePath.literal(lock), "root lock literal",
        AccessKind.READ, AccessKind.WRITE)));
  }

  private void rootLockRow(String label, Function<Path, List<FilesystemRule>> extraRules) throws Exception {
    Path workspace = temporary.toRealPath();
    Path root = Files.createDirectory(workspace.resolve("sessions"));
    Path sessionRoot = root.resolve(LauncherSessionDirectory.NAME);
    Path targets = workspace.resolve("targets");
    Path log = workspace.resolve("root-lock.log");
    List<String> profiles = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.throughServices(diagnostics::add, OsSandboxedProcessLauncher::startProcess,
        new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open,
            Optional.of(root), profile -> {
              profiles.add(profile);
              return profile;
            })
            .portKeepers(TestPortKeepers::scripted));
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/usr/bin/perl", "-MFcntl=:flock", "-e", OPEN_EVERY_MODE,
            targets.toString())
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "root lock row", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE))
        .timeouts(TIMEOUTS)
        .logFile(log.toFile());
    List<FilesystemRule> extra = extraRules.apply(sessionRoot.resolve(ROOT_LOCK));
    extra.forEach(request::filesystemRule);
    System.out.println(label + " extra rules " + extra);
    SandboxedProcess process = launcher.launch(request.build());
    long pid = process.pid();
    List<Path> standIns = new ArrayList<>();
    try {
      assertThat(pid)
          .isGreaterThan(1);
      Path own = onlySession(root, Set.of());
      Path lock = sessionRoot.resolve(MacOsSessionRootLock.FILE_NAME);
      Path control = plant(sessionRoot.resolve(ROOT_CONTROL), standIns);
      final Path writeControl = plant(workspace.resolve(WRITE_CONTROL), standIns);
      System.out.println(label + " own session " + own.getFileName() + ", session root " + namesIn(sessionRoot));
      Map<String, Path> probed = new LinkedHashMap<>();
      probed.put(ROOT_LOCK, lock);
      probed.put(ROOT_CONTROL, control);
      probed.put(WRITE_CONTROL, writeControl);
      System.out.println(label + " targets " + probed);
      publish(targets, probed);
      String written = awaitDone(log);
      final List<String> sandboxed = targetLines(written);
      Path controlTargets = workspace.resolve("control-targets");
      publish(controlTargets, Map.of(ROOT_LOCK, lock));
      SandboxExecResult unsandboxedRun = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e", OPEN_EVERY_MODE,
          controlTargets.toString()));
      List<String> unsandboxed = targetLines(unsandboxedRun.output());
      System.out.println(label + " payload log\n" + written);
      System.out.println(label + " unsandboxed exit " + unsandboxedRun.exitCode() + "\n" + String.join("\n", unsandboxed));

      assertThat(Files.isRegularFile(lock, LinkOption.NOFOLLOW_LINKS))
          .isTrue();
      assertThat(profiles)
          .hasSize(1)
          .allSatisfy(profile -> assertThat(literalAllowsBeforeTheRestrictions(profile, extra))
              .isTrue());
      assertThat(outcomesOf(sandboxed, ROOT_LOCK))
          .containsExactlyElementsOf(Collections.nCopies(MODES.size(), REFUSED));
      for (String mode : List.of("O_EVTONLY", "O_RDONLY", "O_SYMLINK")) {
        assertThat(outcomeIn(sandboxed, ROOT_CONTROL, mode))
            .matches(LOCKED);
      }
      for (String mode : List.of("O_WRONLY", "O_RDWR")) {
        assertThat(outcomeIn(sandboxed, ROOT_CONTROL, mode))
            .isEqualTo(REFUSED);
        assertThat(outcomeIn(sandboxed, WRITE_CONTROL, mode))
            .matches(LOCKED);
      }
      assertThat(unsandboxedRun.exitCode())
          .isZero();
      assertThat(outcomesOf(unsandboxed, ROOT_LOCK))
          .hasSize(MODES.size())
          .allMatch(outcome -> outcome.matches(LOCKED));
    } finally {
      removeStandInsThenClose(standIns, process, pid);
    }
  }

  private static boolean literalAllowsBeforeTheRestrictions(String profile, List<FilesystemRule> extra) {
    List<String> lines = profile.lines()
        .toList();
    int restriction = -1;
    for (int index = 0; index < lines.size() && restriction < 0; index++) {
      if (lines.get(index)
          .contains("(regex #\"^.*/m[^/]*$\")")) {
        restriction = index;
      }
    }
    if (extra.isEmpty()) {
      return restriction >= 0;
    }
    String regex = "(regex #\"" + SeatbeltGlobTranslator.toRegex(extra.getFirst()
        .target()) + "\")";
    int read = indexOfAllow(lines, "(allow file-read* " + regex);
    int write = indexOfAllow(lines, "(allow file-write* " + regex);
    return read >= 0 && write >= 0 && read < restriction && write < restriction;
  }

  private static int indexOfAllow(List<String> lines, String start) {
    for (int index = 0; index < lines.size(); index++) {
      if (lines.get(index)
          .startsWith(start)) {
        return index;
      }
    }
    return -1;
  }

  private static Path plant(Path file, List<Path> standIns) throws IOException {
    Path planted = Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    standIns.add(planted);
    return planted;
  }

  private static String outcomeIn(List<String> lines, String label, String mode) {
    for (String line : lines) {
      Matcher matched = TARGET_LINE.matcher(line);
      if (matched.matches() && matched.group(1)
          .equals(label) && matched.group(2)
          .equals(mode)) {
        return matched.group(3);
      }
    }
    return "no " + mode + " line for " + label;
  }

  private static void controlFifos(Path directory, List<Path> standIns) {
    Path control = directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY);
    String endpoint = "m" + UUID.randomUUID()
        .toString()
        .replace("-", "")
        .substring(0, 15);
    FifoCalls calls = FifoCalls.link();
    for (String suffix : List.of("-in", "-out")) {
      Path fifo = control.resolve(endpoint + suffix);
      int made = calls.mkfifo(fifo, OWNER_READ_WRITE);
      if (made == 0) {
        standIns.add(fifo);
      }
      assertThat(made)
          .isZero();
    }
  }

  private static List<String> namesIn(Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }

  private static Map<String, Path> fifosIn(Path directory, String label) throws IOException {
    Map<String, Path> found = new LinkedHashMap<>();
    try (Stream<Path> entries = Files.list(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY))) {
      for (Path entry : entries.sorted()
          .toList()) {
        if (Files.readAttributes(entry, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
            .isOther()) {
          found.put(label + ":" + entry.getFileName(), entry);
        }
      }
    }
    return found;
  }

  private static List<String> everyMode(Set<String> labels, String outcome) {
    List<String> lines = new ArrayList<>();
    for (String label : labels) {
      for (String mode : MODES) {
        lines.add("TARGET " + label + " MODE " + mode + " open " + outcome);
      }
    }
    return lines;
  }

  private static List<String> outcomesOf(List<String> lines, String label) {
    List<String> outcomes = new ArrayList<>();
    for (String line : lines) {
      Matcher matched = TARGET_LINE.matcher(line);
      if (matched.matches() && matched.group(1)
          .equals(label)) {
        outcomes.add(matched.group(3));
      }
    }
    return outcomes;
  }

  private static void removeStandInsThenClose(List<Path> standIns, SandboxedProcess process, long pid) throws IOException {
    try {
      for (Path standIn : List.copyOf(standIns)) {
        Files.deleteIfExists(standIn);
        standIns.remove(standIn);
      }
    } finally {
      closeChecked(process, pid);
    }
  }

  private static void closeChecked(SandboxedProcess process, long pid) {
    try {
      process.close();
    } finally {
      if (pid > 1 && process.isAlive()) {
        ProcessHandle.of(pid)
            .ifPresent(ProcessHandle::destroyForcibly);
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

  private static List<String> targetLines(String output) {
    return output.lines()
        .filter(line -> line.startsWith("TARGET "))
        .toList();
  }

  private static Path onlySession(Path root, Set<Path> known) throws IOException {
    try (Stream<Path> entries = Files.list(root.resolve(LauncherSessionDirectory.NAME))) {
      List<Path> sessions = entries.filter(Files::isDirectory)
          .filter(entry -> !known.contains(entry))
          .toList();
      assertThat(sessions)
          .hasSize(1);
      return sessions.getFirst();
    }
  }
}
