package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class OwnAddressRowScriptTest {

  private static final Path SCRIPTS = Path.of(System.getProperty("user.dir"))
      .resolve("../scripts")
      .normalize();
  private static final Path ROW = SCRIPTS.resolve("own-address-row.pl");
  private static final Duration ROW_LIMIT = Duration.ofSeconds(20);
  private static final Duration EOF_LIMIT = Duration.ofSeconds(5);
  private static final String CANARY = "a b\nc";
  private static final String PRECHECK = "precheck session-leader=1";
  private static final String WARM = "warm --no-daemon :warden-core:testClasses";
  private static final String AS_IF_ON = "my %kept = map { $_ => 1 } split(/,/, shift); delete @ENV{grep { !$kept{$_} } keys %ENV};"
      + " $^O = shift; umask(oct(shift)); $0 = shift; do $0; die $@ if $@; exit 1";
  private static final String SUDO =
      """
      #!/usr/bin/perl
      use strict;
      use warnings;
      open(my $log, '>>', $ENV{STUB_OUT}) or die;
      if (grep { $_ eq '/bin/sh' } @ARGV) {
        print $log "precheck session-leader=" . (getpgrp() == $$ ? 1 : 0) . "\\n";
        exit($ENV{STUB_PRECHECK} // 0);
      }
      local $/ = "\\0";
      my @records;
      while (defined(my $record = <STDIN>)) {
        chomp($record);
        last if $record eq '';
        push(@records, $record);
      }
      my $canary = grep { $_ eq "ROW_CANARY=a b\\nc" } @records;
      print $log "chain records=" . scalar(@records) . " umask=$records[0] canary=$canary argv=@ARGV\\n";
      close($log);
      my $exit = $ENV{STUB_EXIT} // 0;
      if ($exit eq 'wait') {
        alarm(10);
        my $buffer;
        1 while sysread(STDIN, $buffer, 4096);
        open(my $again, '>>', $ENV{STUB_OUT}) or die;
        print $again "eof\\n";
        exit 0;
      }
      kill($1, $$) if $exit =~ /\\Asig([0-9]+)\\z/;
      sleep(5) if $exit =~ /\\Asig/;
      exit($exit);
      """;
  private static final String GRADLEW =
      """
      #!/bin/sh
      echo "warm $*" >> "${STUB_OUT}"
      exit "${STUB_WARM_EXIT:-0}"
      """;

  private Path base;
  private Path tree;
  private Path out;
  private final Map<String, String> environment = new HashMap<>();
  private final Map<String, String> inherited = new HashMap<>();

  @BeforeEach
  void prepare() throws IOException {
    base = Files.createDirectories(Path.of(System.getProperty("user.dir"), "build", "own-address-row-script-test",
        UUID.randomUUID()
            .toString()));
    tree = Files.createDirectories(base.resolve("tree"));
    executable(tree.resolve("gradlew"), GRADLEW);
    Path stubs = Files.createDirectories(base.resolve("stubs"));
    executable(stubs.resolve("sudo"), SUDO);
    Path shared = base.resolve("shared");
    Files.createDirectories(shared.resolve("caches/modules-2"));
    Files.createDirectories(shared.resolve("wrapper/dists"));
    out = base.resolve("stub-out.txt");
    Files.writeString(out, "");
    environment.put("PATH", stubs + ":/usr/bin:/bin");
    environment.put("HOME", Files.createDirectories(base.resolve("home"))
        .toString());
    environment.put("GRADLE_USER_HOME", shared.toString());
    environment.put("XDG_CACHE_HOME", base.resolve("cache")
        .toString());
    environment.put("STUB_OUT", out.toString());
    environment.put("ROW_CANARY", CANARY);
  }

  @AfterEach
  void removeTheRowsFiles() throws IOException {
    try (Stream<Path> paths = Files.walk(base)) {
      for (Path path : paths.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.delete(path);
      }
    }
  }

  @Test
  void refusesToRunAnywhereButLinux() throws Exception {
    SandboxExecResult result = row("darwin", tree.toString());

    assertThat(result)
        .matches(ran -> ran.exitCode() == 1 && ran.output()
            .contains("the own-address row runs only on Linux"))
        .matches(ran -> stubSilent());
  }

  @Test
  void handsItsUmaskGroupsAndEveryEnvironmentRecordToTheChain() throws Exception {
    SandboxExecResult result = row("linux", tree.toString());

    assertThat(result)
        .matches(ran -> ran.exitCode() == 0);
    assertThat(stubLines())
        .anyMatch(line -> line.startsWith("chain records=") && line.contains(" umask=0027 canary=1 "));
  }

  @Test
  void closesTheChainsInputWhenItIsKilled() throws Exception {
    environment.put("STUB_EXIT", "wait");
    Process started = start("linux", tree.toString());
    MonotonicDeadline handed = MonotonicDeadline.after(ROW_LIMIT);
    while (!stubSaidaLineStartingWith("chain records=") && handed.ahead()) {
      ServiceRoutes.sleep(Duration.ofMillis(50));
    }
    final boolean recordsHanded = stubSaidaLineStartingWith("chain records=");
    started.destroyForcibly();
    MonotonicDeadline closed = MonotonicDeadline.after(EOF_LIMIT);
    while (!stubSaidaLineStartingWith("eof") && closed.ahead()) {
      ServiceRoutes.sleep(Duration.ofMillis(50));
    }
    TestProcesses.killProcessGroup(started);

    assertThat(recordsHanded && stubSaidaLineStartingWith("eof"))
        .isTrue();
  }

  @ParameterizedTest
  @CsvSource({"0, 0", "3, 3", "75, 1", "1, 1", "2, 1", "66, 1", "sig9, 1", "sig15, 1"})
  void mapsTheChainsEndToItsOwnExit(String chain, int expected) throws Exception {
    environment.put("STUB_EXIT", chain);

    SandboxExecResult result = row("linux", tree.toString());

    assertThat(result)
        .matches(ran -> ran.exitCode() == expected);
  }

  @Test
  void runsTheRootPrecheckAsaSessionLeader() throws Exception {
    row("linux", tree.toString());

    assertThat(stubLines())
        .contains(PRECHECK);
  }

  @Test
  void refusesaMissingPrerequisiteBeforeItCreatesAnything() throws Exception {
    environment.put("STUB_PRECHECK", "1");

    SandboxExecResult result = row("linux", tree.toString());
    boolean created = Files.exists(tree.resolve("build")) || Files.exists(base.resolve("cache"));

    assertThat(result)
        .matches(ran -> ran.exitCode() == 1 && ran.output()
            .contains(" with a root 0600 lock is missing"))
        .matches(ran -> !created && stubSaid(PRECHECK));
  }

  @ParameterizedTest
  @CsvSource(value = {"OWN_ADDRESS_ROW_GRACE, 0, 1 to 300", "OWN_ADDRESS_ROW_GRACE, 301, 1 to 300",
      "OWN_ADDRESS_ROW_SETTLE, 5s, 1 to 300", "OWN_ADDRESS_ROW_SETTLE, -1, 1 to 300", "OWN_ADDRESS_ROW_SETTLE, 301, 1 to 300",
      "OWN_ADDRESS_ROW_LOCK_WAIT, 3601, 0 to 3600", "OWN_ADDRESS_ROW_LOCK_WAIT, -1, 0 to 3600",
      "OWN_ADDRESS_ROW_LOCK_WAIT, '', 0 to 3600"}, emptyValue = "")
  void refusesaRowSettingOutsideItsRangeBeforeItCreatesAnything(String name, String value, String range) throws Exception {
    environment.put(name, value);

    SandboxExecResult result = row("linux", tree.toString());
    boolean created = Files.exists(tree.resolve("build")) || Files.exists(base.resolve("cache"));

    assertThat(result)
        .matches(ran -> ran.exitCode() == 2 && ran.output()
            .contains(name + " must be a whole number of seconds from " + range))
        .matches(ran -> !created && stubSilent());
  }

  @Test
  void handsTheChainaRowSettingAtTheEndsOfItsRange() throws Exception {
    environment.put("OWN_ADDRESS_ROW_GRACE", "1");
    environment.put("OWN_ADDRESS_ROW_SETTLE", "300");
    environment.put("OWN_ADDRESS_ROW_LOCK_WAIT", "3600");

    SandboxExecResult result = row("linux", tree.toString());

    assertThat(result)
        .matches(ran -> ran.exitCode() == 0);
    assertThat(stubLines())
        .anyMatch(line -> line.startsWith("chain records=") && line.contains(" /usr/bin/flock -w 3600 -E 75 ")
            && line.endsWith(" 1 300"));
  }

  @ParameterizedTest
  @CsvSource(value = {"''", "--online", "--offline --late"}, emptyValue = "")
  void refusesaUsageItDoesNotKnowWithExit2(String flags) throws Exception {
    List<String> arguments = new ArrayList<>(List.of(tree.toString()));
    arguments.addAll(flags.isEmpty() ? List.of() : List.of(flags.split(" ")));
    SandboxExecResult result = flags.isEmpty() ? row("linux") : row("linux", arguments.toArray(String[]::new));

    assertThat(result)
        .matches(ran -> ran.exitCode() == 2 && ran.output()
            .contains("usage: own-address-row.pl TREE [--offline] [--warm]"))
        .matches(ran -> stubSilent());
  }

  @ParameterizedTest
  @CsvSource({"tree", "rocache", "cache"})
  void refusesaPathUnderaDirectoryTheRowMountsOverBeforeItCreatesAnything(String where) throws Exception {
    Path hidden = Files.createTempDirectory(Path.of("/tmp"), "own-address-row-script-test-");
    try {
      Path refusedTree = tree;
      if (where.equals("tree")) {
        refusedTree = Files.createDirectories(hidden.resolve("tree"));
      } else if (where.equals("rocache")) {
        Files.createDirectories(hidden.resolve("ro/modules-2"));
        environment.put("GRADLE_RO_DEP_CACHE", hidden.resolve("ro")
            .toString());
      } else {
        environment.put("XDG_CACHE_HOME", hidden.resolve("cache")
            .toString());
      }

      SandboxExecResult result = row("linux", refusedTree.toString());
      boolean created = Files.exists(refusedTree.resolve("build")) || Files.exists(hidden.resolve("cache"));

      assertThat(result)
          .matches(ran -> ran.exitCode() == 1 && ran.output()
              .contains("which the row mounts over, so the row would not see it"))
          .matches(ran -> !created && stubSilent());
    } finally {
      try (Stream<Path> paths = Files.walk(hidden)) {
        for (Path path : paths.sorted(Comparator.reverseOrder())
            .toList()) {
          Files.delete(path);
        }
      }
    }
  }

  @Test
  void namesAnEnvironmentRecordUnderaHiddenPathByNameOnly() throws Exception {
    environment.put("TMPDIR", "/tmp/own-address-row-script-test-record");

    SandboxExecResult result = row("linux", tree.toString());

    assertThat(result)
        .matches(ran -> ran.exitCode() == 0)
        .matches(ran -> ran.output()
            .contains("these environment records name paths under a directory the row mounts over"))
        .matches(ran -> ran.output()
            .contains(" TMPDIR") && !ran.output()
            .contains("own-address-row-script-test-record"));
  }

  @Test
  void handsTheCallersReadOnlyDependencyCacheToTheChain() throws Exception {
    Path readOnly = Files.createDirectories(base.resolve("ro/modules-2"))
        .getParent();
    environment.put("GRADLE_RO_DEP_CACHE", readOnly.toString());

    row("linux", tree.toString());

    assertThat(stubLines())
        .anyMatch(line -> line.startsWith("chain records=") && line.contains(" " + readOnly + " "));
  }

  @Test
  void refusesaReadOnlyDependencyCacheWithoutModulesBeforeTheChain() throws Exception {
    Path readOnly = Files.createDirectories(base.resolve("ro-empty"));
    environment.put("GRADLE_RO_DEP_CACHE", readOnly.toString());

    SandboxExecResult result = row("linux", tree.toString());

    assertThat(result)
        .matches(ran -> ran.exitCode() == 1 && ran.output()
            .contains(readOnly + "/modules-2 is missing, so the offline calls have no dependency cache"
                + " (from GRADLE_RO_DEP_CACHE)"))
        .matches(ran -> stubSaid(PRECHECK));
  }

  @Test
  void warmsTheCacheAfterThePrecheckAndBeforeTheChainOnlyWhenAsked() throws Exception {
    row("linux", tree.toString());
    List<String> without = stubLines();
    Files.writeString(out, "");

    row("linux", tree.toString(), "--warm");
    List<String> with = stubLines();

    assertThat(without)
        .noneMatch(line -> line.startsWith("warm "));
    assertThat(with)
        .startsWith(PRECHECK, WARM)
        .anyMatch(line -> line.startsWith("chain records="));
  }

  @Test
  void failsAndNamesaWarmUpThatFailedBeforeTheChain() throws Exception {
    environment.put("STUB_WARM_EXIT", "1");

    SandboxExecResult result = row("linux", tree.toString(), "--warm");
    Path real = tree.toRealPath();

    assertThat(result)
        .matches(ran -> ran.exitCode() == 1 && ran.output()
            .contains("the warm-up './gradlew --no-daemon :warden-core:testClasses' in " + real
                + " ended with 1"))
        .matches(ran -> stubSaid(PRECHECK, WARM));
  }

  @ParameterizedTest
  @CsvSource({"0", "1"})
  void handsTheChainaRowSettingAtTheLowerEndsOfItsRange(String lockWait) throws Exception {
    environment.put("OWN_ADDRESS_ROW_GRACE", "1");
    environment.put("OWN_ADDRESS_ROW_SETTLE", "1");
    environment.put("OWN_ADDRESS_ROW_LOCK_WAIT", lockWait);

    SandboxExecResult result = row("linux", tree.toString());

    assertThat(result)
        .matches(ran -> ran.exitCode() == 0);
    assertThat(stubLines())
        .anyMatch(line -> line.startsWith("chain records=") && line.contains(" /usr/bin/flock -w " + lockWait + " -E 75 ")
            && line.endsWith(" 1 1"));
  }

  @Test
  void warmsBesideaReadOnlyDependencyCacheThatIsTheSharedHomesOwn() throws Exception {
    environment.put("GRADLE_RO_DEP_CACHE", base.resolve("shared/caches/../caches")
        .toString());

    SandboxExecResult result = row("linux", tree.toString(), "--warm");

    assertThat(result)
        .matches(ran -> ran.exitCode() == 0);
    assertThat(stubLines())
        .startsWith(PRECHECK, WARM)
        .anyMatch(line -> line.startsWith("chain records="));
  }

  @Test
  void refusesaWarmUpBesideaReadOnlyDependencyCacheWhoseSharedHomeDoesNotResolveYetSayingSo() throws Exception {
    Path absent = base.resolve("absent-home");
    environment.put("GRADLE_USER_HOME", absent.toString());
    environment.put("GRADLE_RO_DEP_CACHE", absent.resolve("caches")
        .toString());

    SandboxExecResult result = row("linux", tree.toString(), "--warm");
    boolean created = Files.exists(tree.resolve("build")) || Files.exists(base.resolve("cache")) || Files.exists(absent);

    assertThat(result)
        .matches(ran -> ran.exitCode() == 2 && ran.output()
            .contains(absent.resolve("caches") + " does not resolve yet. Create it, or run without --warm.")
            && !ran.output()
            .contains("names another one"))
        .matches(ran -> !created && stubSilent());
  }

  @Test
  void refusesaWarmUpBesideaReadOnlyDependencyCacheBeforeItCreatesAnything() throws Exception {
    Path readOnly = Files.createDirectories(base.resolve("ro/modules-2"))
        .getParent();
    environment.put("GRADLE_RO_DEP_CACHE", readOnly.toString());

    SandboxExecResult result = row("linux", tree.toString(), "--warm");
    boolean created = Files.exists(tree.resolve("build")) || Files.exists(base.resolve("cache"));

    assertThat(result)
        .matches(ran -> ran.exitCode() == 2 && ran.output()
            .contains("which the calls do not read while GRADLE_RO_DEP_CACHE names another one. They still read the"
                + " wrapper, JDKs, gradle.properties and init scripts from "))
        .matches(ran -> !created && stubSilent());
  }

  @Test
  void handsTheChainaRelativeTreeAsAnAbsolutePath() throws Exception {
    SandboxExecResult result = rowIn(base, "linux", "tree");
    Path real = tree.toRealPath();

    assertThat(result)
        .matches(ran -> ran.exitCode() == 0);
    assertThat(stubLines())
        .anyMatch(line -> line.startsWith("chain records=") && line.contains(" holder " + real + " "));
  }

  @Test
  void refusesaTreeThatIsNoDirectoryWithExit2() throws Exception {
    SandboxExecResult result = rowIn(base, "linux", "no-such-tree");

    assertThat(result)
        .matches(ran -> ran.exitCode() == 2)
        .matches(ran -> stubSilent());
  }

  @Test
  void runsWithOnlyTheEnvironmentTheRowGivesIt() throws Exception {
    inherited.put("GRADLE_RO_DEP_CACHE", Files.createDirectories(base.resolve("ro-inherited"))
        .toString());
    inherited.put("OWN_ADDRESS_ROW_GRACE", "0");
    inherited.put("OWN_ADDRESS_ROW_LOCK_WAIT", "0");

    SandboxExecResult result = row("linux", tree.toString(), "--warm");

    assertThat(result)
        .matches(ran -> ran.exitCode() == 0);
    assertThat(stubLines())
        .startsWith(PRECHECK, WARM)
        .anyMatch(line -> line.startsWith("chain records=") && line.contains(" /usr/bin/flock -w 60 -E 75 ")
            && line.endsWith(" 30 30") && !line.contains("ro-inherited"));
  }

  private SandboxExecResult row(String system, String... arguments) throws Exception {
    return rowIn(base, system, arguments);
  }

  private SandboxExecResult rowIn(Path directory, String system, String... arguments) throws Exception {
    Process started = startIn(directory, system, arguments);
    return TestProcesses.completed(started, ROW_LIMIT, List.of(ROW.toString()));
  }

  private Process start(String system, String... arguments) throws IOException {
    return startIn(base, system, arguments);
  }

  private Process startIn(Path directory, String system, String... arguments) throws IOException {
    String kept = String.join(",", environment.keySet());
    List<String> command = new ArrayList<>(List.of("/usr/bin/perl", "-e", AS_IF_ON, kept, system, "0027", ROW.toString()));
    command.addAll(List.of(arguments));
    Map<String, String> handed = new HashMap<>(inherited);
    handed.putAll(environment);
    return TestProcesses.start(command, directory, handed);
  }

  private boolean stubSilent() {
    List<String> lines = stubLines();
    return lines.isEmpty();
  }

  private boolean stubSaid(String... said) {
    List<String> lines = stubLines();
    return lines.equals(List.of(said));
  }

  private boolean stubSaidaLineStartingWith(String start) {
    List<String> lines = stubLines();
    return lines.stream()
        .anyMatch(line -> line.startsWith(start));
  }

  private List<String> stubLines() {
    try {
      return Files.readAllLines(out);
    } catch (IOException unreadable) {
      return List.of("unreadable: " + unreadable.getMessage());
    }
  }

  private static void executable(Path file, String content) throws IOException {
    Files.writeString(file, content);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rwx------"));
  }
}
