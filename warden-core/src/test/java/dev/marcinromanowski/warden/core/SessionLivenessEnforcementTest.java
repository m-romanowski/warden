package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
@Tag("session-sweep")
class SessionLivenessEnforcementTest {

  private static final Duration PROBE_LIMIT = Duration.ofSeconds(180);
  private static final Duration UNIT_END_LIMIT = Duration.ofMillis(4500);
  private static final int HAND_UNLOADS = 20;
  private static final String BODY = "  #include <abstractions/base>\n  /** r,\n";
  private static final String MASK_SYSTEMD = "/bin/mount -t tmpfs none /run/systemd && exec \"$0\" \"$@\"";
  private static final List<String> SUDO = List.of("/usr/bin/sudo", "-n");
  private static final List<String> FRESH = List.of("/usr/bin/sudo", "-n", "/usr/bin/unshare", "--pid", "--fork", "--mount-proc",
      "--kill-child");
  private static final List<String> FRESH_NO_UNIT = concat(FRESH, List.of("/bin/sh", "-c", MASK_SYSTEMD));
  private static final List<String> HOST_NO_UNIT = List.of("/usr/bin/sudo", "-n", "/usr/bin/unshare", "--mount", "/bin/sh", "-c",
      MASK_SYSTEMD);
  private static final List<String> HOST_PROC_NO_UNIT = List.of("/usr/bin/sudo", "-n", "/usr/bin/unshare", "--pid", "--fork", "--mount",
      "/bin/sh", "-c", MASK_SYSTEMD);
  private static final String DECOY_LOOP = "while :; do if /bin/cat decoy.txt > /dev/null 2>&1; then echo decoy-read; else echo"
      + " decoy-denied; fi; /bin/sleep 0.05; done";
  private static final String FORK_CHAIN = "if /bin/cat decoy.txt > /dev/null 2>&1; then echo decoy-read; else echo decoy-denied; fi\n"
      + "/bin/sleep 0.02\n/bin/sh chain.sh &\n";

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(true);
  }

  @Test
  void sweepFromaFreshPidNamespaceKeepsaLiveSessionWhoseLockWasAbandoned() throws Exception {
    LiveDecoySession live = decoySession("k1", DECOY_LOOP);
    try {
      int mark = live.abandonOnceDenied();

      String swept = probe(FRESH, "sweep");

      assertThat(swept)
          .contains("kept sandbox session " + live.id(), "exit 75");
      assertThat(live.deniedThroughout(mark))
          .isTrue();
      assertThat(loaded(live.id()))
          .isEqualTo(3);
    } finally {
      live.process()
          .close();
    }
  }

  @Test
  void handUnloadFromTheHostOfaLiveSessionAnswersCarryingFromTheInitialNamespace() throws Exception {
    LiveDecoySession live = decoySession("k1h", DECOY_LOOP);
    try {
      int mark = live.abandonOnceDenied();

      HelperRun run = installed(SUDO, "unload", live.id());

      assertThat(run.exit())
          .isEqualTo(75);
      assertThat(run.decider())
          .isEqualTo("D1");
      assertThat(live.deniedThroughout(mark))
          .isTrue();
    } finally {
      live.process()
          .close();
    }
  }

  @Test
  void handUnloadFromaFreshPidNamespaceKeepsaLiveSessionWithAndWithoutaUnit() throws Exception {
    LiveDecoySession live = decoySession("k1n", DECOY_LOOP);
    try {
      int mark = live.abandonOnceDenied();

      HelperRun throughTheUnit = installed(FRESH, "unload", live.id());
      HelperRun withoutaUnit = installed(FRESH_NO_UNIT, "unload", live.id());
      HelperRun sharingTheHostsProc = installed(HOST_PROC_NO_UNIT, "unload", live.id());

      assertThat(List.of(throughTheUnit.exit() + " " + throughTheUnit.decider(), withoutaUnit.exit() + " " + withoutaUnit.decider()))
          .containsExactly("75 D2", "77 last");
      assertThat(sharingTheHostsProc.exit())
          .isIn(75, 77);
      assertThat(live.deniedThroughout(mark))
          .isTrue();
      assertThat(loaded(live.id()))
          .isEqualTo(3);
    } finally {
      live.process()
          .close();
    }
  }

  @Test
  void unloadWhileaSeparateLauncherHoldsTheSessionLockBetweenItsLoadAndItsStartAnswersFromStepOne() throws Exception {
    List<String> command = concat(java(), List.of("held-after-load", Files.createDirectories(scratch.resolve("k1l"))
        .toString()));
    Process launcher = TestProcesses.start(command);
    String id = null;
    try {
      id = awaitPrinted(launcher, HeldAfterLoadHost.LOADED);

      Optional<String> kept = AppArmorSessionPolicy.unload(id, SandboxTimeouts.defaults(), TestHostTools.SUDO);

      assertThat(kept)
          .hasValueSatisfying(why -> assertThat(why)
              .contains("exit 75", "warden-unload-decider: step1"));
      assertThat(loaded(id))
          .isEqualTo(3);
    } finally {
      launcher.destroyForcibly();
      launcher.waitFor();
      if (id != null) {
        LeftSessions.end(id);
      }
    }
  }

  @Test
  void twoMoreSweepsFromaFreshPidNamespaceWithoutaUnitKeepTheLiveSession() throws Exception {
    LiveDecoySession live = decoySession("k2", DECOY_LOOP);
    try {
      int mark = live.abandonOnceDenied();

      String first = probe(FRESH_NO_UNIT, "sweep");
      String second = probe(FRESH_NO_UNIT, "sweep");

      assertThat(List.of(first, second))
          .allSatisfy(swept -> assertThat(swept)
              .contains("kept sandbox session " + live.id(), "exit 77"));
      assertThat(live.deniedThroughout(mark))
          .isTrue();
      assertThat(loaded(live.id()))
          .isEqualTo(3);
    } finally {
      live.process()
          .close();
    }
  }

  @Test
  void sessionOfaKilledJvmInAnEndedNamespaceIsReclaimedFromaFreshNamespaceFromTheHostAndFromTheHostWithoutaUnit() throws Exception {
    String throughTheUnit = abandonedInAnEndedNamespace("k3a");
    String fromaFreshNamespace = probe(FRESH, "sweep");
    String fromTheHost = abandonedInAnEndedNamespace("k3b");
    List<String> hostReports = new ArrayList<>();
    BwrapSessionStore.sweep(hostReports::add, TestHostTools.SUDO);
    String withoutaUnit = abandonedInAnEndedNamespace("k3c");
    String fromTheHostWithoutaUnit = probe(HOST_NO_UNIT, "sweep");

    assertThat(fromaFreshNamespace)
        .contains("reclaimed abandoned sandbox session " + throughTheUnit);
    assertThat(hostReports)
        .contains("reclaimed abandoned sandbox session " + fromTheHost);
    assertThat(fromTheHostWithoutaUnit)
        .contains("reclaimed abandoned sandbox session " + withoutaUnit);
    assertThat(LinuxSessionState.wardenProfiles())
        .noneMatch(profile -> profile.contains(throughTheUnit) || profile.contains(fromTheHost) || profile.contains(withoutaUnit));
  }

  @Test
  void secondJvmInTheSameNamespaceWithoutaUnitReclaimsTheSessionTheFirstAbandoned() throws Exception {
    Path directory = Files.createDirectories(scratch.resolve("k4"));
    List<String> command = concat(FRESH, List.of("/bin/sh", "-c", "/bin/mount -t tmpfs none /run/systemd && \"$@\" launch-end-halt '"
        + directory + "' && exec \"$@\" sweep", "sh"));

    String output = run(concat(command, jvm()));
    String id = printed(output, "abandoned ");

    assertThat(output)
        .contains("report reclaimed abandoned sandbox session " + id);
    assertThat(loaded(id))
        .isZero();
  }

  @Test
  void launchAndCloseInsideaFreshNamespaceUnloadWithAndWithoutaUnit() throws Exception {
    String throughTheUnit = probe(FRESH, "launch-close", Files.createDirectories(scratch.resolve("k5a"))
        .toString());
    String withoutaUnit = probe(FRESH_NO_UNIT, "launch-close", Files.createDirectories(scratch.resolve("k5b"))
        .toString());

    assertThat(List.of(throughTheUnit, withoutaUnit))
        .allSatisfy(output -> {
          assertThat(output)
              .contains("closed ")
              .doesNotContain("kept sandbox session");
          assertThat(loaded(printed(output, "closed ")))
              .isZero();
        });
  }

  @Test
  void forkChainPayloadAnswersCarryingToEveryHandUnloadAndStaysDenied() throws Exception {
    LiveDecoySession live = decoySession("kf", "/bin/sh chain.sh & exec /bin/sleep 600");
    try {
      int mark = live.abandonOnceDenied();
      List<String> answers = new ArrayList<>();
      for (int unload = 0; unload < HAND_UNLOADS; unload++) {
        HelperRun run = installed(SUDO, "unload", live.id());
        answers.add(run.exit() + " " + run.decider());
      }

      assertThat(answers)
          .hasSize(HAND_UNLOADS)
          .containsOnly("75 D1");
      assertThat(live.deniedThroughout(mark))
          .isTrue();
    } finally {
      live.process()
          .close();
    }
  }

  @Test
  void confinedCallerHandsTheDecisionToTheUnitForaDeadSessionAndaLiveOne() throws Exception {
    String profile = "confined-caller-" + GeneratedPolicyHelper.newSessionId()
        .substring(0, 12);
    Path policy = Files.writeString(scratch.resolve(profile), "profile " + profile + " flags=(unconfined) {\n}\n");
    try {
      root("/usr/sbin/apparmor_parser", "-K", "-a", policy.toString());
      confinedCallerRow(profile);
    } finally {
      root("/usr/sbin/apparmor_parser", "-R", policy.toString());
    }
  }

  private void confinedCallerRow(String profile) throws Exception {
    LiveDecoySession live = decoySession("kc", DECOY_LOOP);
    String dead = null;
    try {
      dead = abandonedInAnEndedNamespace("kc-dead");
      int mark = live.abandonOnceDenied();
      List<String> confined = concat(SUDO, List.of("aa-exec", "-p", profile, "--"));

      HelperRun deadRun = installed(confined, "unload", dead);
      HelperRun liveRun = installed(confined, "unload", live.id());

      assertThat(deadRun.exit() + " " + deadRun.decider())
          .isEqualTo("0 D2");
      assertThat(liveRun.exit() + " " + liveRun.decider())
          .isEqualTo("75 D2");
      assertThat(live.deniedThroughout(mark))
          .isTrue();
    } finally {
      live.process()
          .close();
      if (dead != null) {
        LeftSessions.end(dead);
      }
    }
  }

  @Test
  void canaryHiddenByHidepidKeepsaLiveSessionInsteadOfAnsweringFromaScanThatSeesTooLittle() throws Exception {
    LiveDecoySession live = decoySession("kh", DECOY_LOOP);
    try {
      int mark = live.abandonOnceDenied();
      List<String> hidden = concat(SUDO, List.of("/usr/bin/unshare", "--mount", "/bin/sh", "-c", "/bin/mount -t proc -o hidepid=2,gid="
          + GeneratedPolicyHelper.id("-g") + " proc /proc && /bin/mount -t tmpfs none /run/systemd && exec /usr/sbin/capsh"
          + " --drop=cap_sys_ptrace --shell=\"$0\" -- \"$@\""));

      HelperRun run = installed(hidden, "unload", live.id());

      assertThat(run.exit() + " " + run.decider())
          .isEqualTo("77 last");
      assertThat(live.deniedThroughout(mark))
          .isTrue();
      assertThat(loaded(live.id()))
          .isEqualTo(3);
    } finally {
      live.process()
          .close();
    }
  }

  @Test
  void loadOveraLiveSessionRacingAnUnloadInItsNamespaceIsRefusedAndTheUnloadKeeps() throws Exception {
    LiveDecoySession live = decoySession("kl3", DECOY_LOOP);
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .installedStoreAndProfiles()
        .handingOffParser(Duration.ofSeconds(2))
        .build()) {
      int mark = live.abandonOnceDenied();
      Path body = Files.writeString(scratch.resolve("kl3.body"), BODY);
      List<String> racing = concat(GeneratedPolicyHelper.FRESH_PID_NAMESPACE, List.of("/bin/sh", "-c", "\"$0\" load \"$1\" < \"$2\" 2>&1 &"
          + " l=$!; n=0; until [ -e \"$3\" ] && k=$(set -- $(/usr/bin/stat -c '%d %i' \"$3\"); printf '%02x:%02x:%s'"
          + " $(( ($1 >> 8) & 0xfff | ($1 >> 32) & ~0xfff )) $(( $1 & 0xff | ($1 >> 12) & ~0xff )) \"$2\")"
          + " && /usr/bin/grep -qE \"FLOCK.*WRITE.* $k \" /proc/locks;"
          + " do n=$((n + 1)); if [ $n -ge 2000 ]; then echo 'VOID: the load never held its lock'; wait $l; exit 0; fi;"
          + " /bin/sleep 0.01; done; \"$0\" unload \"$1\" 2>&1; u=$?; wait $l; echo \"load=$? unload=$u\""));

      HelperRun run = helper.run(racing, "", live.id(), body.toString(), helper.lock(live.id())
          .toString());

      assertThat(run.out())
          .noneMatch(line -> line.startsWith("VOID"))
          .contains("load=73 unload=77", HelperRun.DECIDER + "last", "warden-load-refused: a profile of this session is already loaded");
      assertThat(helper.origin(live.id()))
          .doesNotExist();
      assertThat(live.deniedThroughout(mark))
          .isTrue();
      assertThat(loaded(live.id()))
          .isEqualTo(3);
    } finally {
      live.process()
          .close();
    }
  }

  @Test
  void loadOveraDanglingOriginLinkIsRefusedLeavingNothingLoadedAndTheLinkUnchanged() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    Path origin = AppArmorSessionPolicy.POLICY_DIRECTORY.resolve(id + ".origin");
    root("/bin/ln", "-s", "/nonexistent-origin-target", origin.toString());
    try {
      HelperRun run = HelperRun.finished(HelperRun.start(scratch, concat(SUDO, List.of(AppArmorSessionPolicy.POLICY_HELPER.toString(),
          "load", id)), BODY), PROBE_LIMIT);

      assertThat(run.exit())
          .isEqualTo(73);
      assertThat(run.err())
          .contains("warden-load-refused: the origin could not be published, and what this load loaded is removed");
      assertThat(loaded(id))
          .isZero();
      assertThat(TestProcesses.run(concat(SUDO, List.of("/usr/bin/test", "-L", origin.toString())))
          .exitCode())
          .isZero();
    } finally {
      root("/usr/bin/unlink", origin.toString());
      LeftSessions.unloadIfLoaded(id);
    }
  }

  @Test
  void unitWhoseHelperTrapsTermEndsAtItsBoundBySigkillAndFreesTheLock() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    Path termSeen = scratch.resolve("term-seen");
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .fakeParser(Duration.ZERO)
        .installedSystemdRun()
        .seam("$SIG{TERM} = sub { remove_work(); POSIX::_exit(143) };", "$SIG{TERM} = sub { open(my $seen, \">\", \"" + termSeen
            + "\"); close $seen };")
        .seam("  $SIG{PIPE} = \"IGNORE\";\n", "  $SIG{PIPE} = \"IGNORE\";\n  take_lock();\n  Time::HiRes::sleep(10);\n")
        .build()) {
      helper.list(id);
      long started = System.nanoTime();

      HelperRun run = helper.run(GeneratedPolicyHelper.FRESH_PID_NAMESPACE, "", "unload", id, "4000");
      long remaining = UNIT_END_LIMIT.toNanos() - (System.nanoTime() - started);
      SandboxedPayloadRows.pause(Duration.ofNanos(Math.max(0, remaining)));
      boolean unitGone = unitProcessesOf(id)
          .isEmpty();
      boolean lockFree = TestProcesses.run(concat(SUDO, List.of("/usr/bin/flock", "-n", helper.lock(id)
              .toString(), "/bin/true")))
          .exitCode() == 0;

      assertThat(run.exit() + " " + run.decider())
          .isEqualTo("77 last");
      assertThat(unitGone)
          .isTrue();
      assertThat(lockFree)
          .isTrue();
      assertThat(termSeen)
          .doesNotExist();
    }
  }

  private LiveDecoySession decoySession(String name, String payload) throws IOException {
    CapturingLaunchHost host = new CapturingLaunchHost();
    Path root = Files.createDirectories(scratch.resolve(name));
    Path decoy = Files.writeString(root.resolve("decoy.txt"), "decoy");
    Files.writeString(root.resolve("chain.sh"), FORK_CHAIN);
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", payload), 0,
        List.of(FilesystemRule.allow(RulePath.tree(root), "root", AccessKind.READ, AccessKind.EXECUTE),
            FilesystemRule.deny(RulePath.literal(decoy), "decoy", AccessKind.READ)));
    SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(request);
    return new LiveDecoySession(process, host, request.logFile()
        .toPath());
  }

  private String abandonedInAnEndedNamespace(String name) throws IOException {
    return printed(probe(FRESH, "launch-end-halt", Files.createDirectories(scratch.resolve(name))
        .toString()), "abandoned ");
  }

  private HelperRun installed(List<String> wrapper, String... arguments) throws IOException {
    List<String> command = new ArrayList<>(wrapper);
    command.add(AppArmorSessionPolicy.POLICY_HELPER.toString());
    command.addAll(List.of(arguments));
    return HelperRun.finished(HelperRun.start(scratch, command, ""), PROBE_LIMIT);
  }

  private static long loaded(String sessionId) throws IOException {
    return LinuxSessionState.wardenProfiles()
        .stream()
        .filter(profile -> profile.contains(sessionId))
        .count();
  }

  private static List<String> unitProcessesOf(String sessionId) throws IOException {
    List<String> found = new ArrayList<>();
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        try {
          String commandLine = Files.readString(entry.resolve("cmdline"), StandardCharsets.ISO_8859_1);
          if (commandLine.contains("\0unload-initial\0" + sessionId + "\0")) {
            found.add(entry.getFileName() + " " + commandLine.replace('\0', ' '));
          }
        } catch (IOException gone) {
          continue;
        }
      }
    }
    return found;
  }

  private static String probe(List<String> wrapper, String... arguments) throws IOException {
    return run(concat(concat(wrapper, jvm()), List.of(arguments)));
  }

  private static String run(List<String> command) throws IOException {
    return TestProcesses.completed(TestProcesses.start(command), PROBE_LIMIT, command)
        .output();
  }

  private static List<String> jvm() throws IOException {
    return concat(List.of("/usr/bin/setpriv", "--reuid=" + GeneratedPolicyHelper.id("-u"), "--regid=" + GeneratedPolicyHelper.id("-g"),
        "--init-groups", "/usr/bin/env", "HOME=" + System.getProperty("user.home"), "PATH=" + System.getenv("PATH")), java());
  }

  private static List<String> java() {
    return List.of(Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "--enable-native-access=ALL-UNNAMED", "-Djava.io.tmpdir=" + System.getProperty("java.io.tmpdir"), "-cp",
        System.getProperty("java.class.path"), SessionScanProbe.class.getName());
  }

  private static String printed(String output, String prefix) {
    return output.lines()
        .filter(line -> line.startsWith(prefix))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("no \"" + prefix + "\" line in: " + output))
        .substring(prefix.length());
  }

  private static String awaitPrinted(Process process, String prefix) throws IOException {
    BufferedReader lines = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
    List<String> seen = new ArrayList<>();
    for (String line = lines.readLine(); line != null; line = lines.readLine()) {
      if (line.startsWith(prefix)) {
        return line.substring(prefix.length());
      }
      seen.add(line);
    }
    throw new IllegalStateException("the launcher printed no \"" + prefix + "\" line: " + seen);
  }

  private static void root(String... command) throws IOException {
    DescriptorExhaustionProbe.requireZero(TestProcesses.run(concat(SUDO, List.of(command))));
  }

  private static List<String> concat(List<String> first, List<String> second) {
    List<String> joined = new ArrayList<>(first);
    joined.addAll(second);
    return List.copyOf(joined);
  }
}
