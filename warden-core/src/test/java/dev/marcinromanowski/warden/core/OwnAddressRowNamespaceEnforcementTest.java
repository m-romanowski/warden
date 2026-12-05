package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OwnAddressRowNamespaceEnforcementTest {

  private static final Path SCRIPTS = Path.of(System.getProperty("user.dir"))
      .resolve("../scripts")
      .normalize();
  private static final Duration SCENARIO_LIMIT = Duration.ofSeconds(240);
  private static final String FAKE = "0123456789abcdef0123456789abcdef";
  private static final String FAKE2 = "fedcba9876543210fedcba9876543210";
  private static final String NEW = "00112233445566778899aabbccddeeff";

  private Path scratch;

  @BeforeEach
  void createTheScratch() throws IOException {
    scratch = Files.createTempDirectory(Path.of("/var/tmp"), "warden-own-address-row-");
  }

  @AfterEach
  void removeTheScratch() throws IOException {
    try (Stream<Path> paths = Files.walk(scratch)) {
      for (Path path : paths.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.delete(path);
      }
    }
  }

  @Test
  void passesaRowWhoseStepsPassAndMapsTheVerdictWithoutTouchingTheHostStore() throws Exception {
    OwnAddressRowScenario run = scenario("P0");

    assertThat(run)
        .matches(ran -> ran.value("r-exit")
            .equals("0"))
        .matches(ran -> ran.value("verdict3-exit")
            .equals("3") && ran.value("verdict1-exit")
            .equals("1"))
        .matches(ran -> ran.has("r-out: stand-in verdict 0"))
        .matches(ran -> helperCalledForEvery(ran, " load ", "info: session "))
        .matches(ran -> !ran.value("helper")
            .contains(FAKE))
        .matches(ran -> ran.value("outer-store")
            .contains(FAKE));
  }

  @ParameterizedTest
  @ValueSource(strings = {"KILL", "TERM", "IO"})
  void endsTheWholeFamilyWithTermFirstWhateverEndsTheRow(String signal) throws Exception {
    OwnAddressRowScenario run = scenario("L1-" + signal);

    assertThat(run)
        .matches(ran -> Integer.parseInt(ran.value("family-before")) > 0)
        .matches(ran -> ran.has("sees192=1"))
        .matches(ran -> !ran.value("termlogged")
            .equals("0"))
        .matches(ran -> ran.value("settled")
            .equals("1"));
  }

  @Test
  void endsTheNamespaceWhenItsOuterUnshareIsKilled() throws Exception {
    OwnAddressRowScenario run = scenario("L2");

    assertThat(run)
        .matches(ran -> Integer.parseInt(ran.value("family-before")) > 0)
        .matches(ran -> ran.value("family-at-return")
            .equals("0"));
  }

  @Test
  void keepsTheSetupOutOfTheNetworkNamespaceItStartedIn() throws Exception {
    OwnAddressRowScenario run = scenario("L3");

    assertThat(run)
        .matches(ran -> ran.has("sees192=1"))
        .matches(ran -> ran.value("outer-has-setup")
            .equals("0"))
        .matches(ran -> ran.value("r-exit")
            .equals("0"));
  }

  @Test
  void startsTheRuleOnlyAfterTheFirstCallsProcessesEnded() throws Exception {
    OwnAddressRowScenario run = scenario("L4");

    assertThat(run)
        .matches(ran -> ran.has("info: short leftover started"))
        .matches(ran -> ran.value("at-rule")
            .equals("0"))
        .matches(ran -> ran.value("r-exit")
            .equals("0"));
  }

  @Test
  void failsaRowWhoseCallLeavesaProcessPastTheSettle() throws Exception {
    OwnAddressRowScenario run = scenario("L5");

    assertThat(run)
        .matches(ran -> ran.value("r-exit")
            .equals("1"))
        .matches(ran -> ran.has("left 2 s after the Gradle call: "));
  }

  @Test
  void handsTheCallsTheCallersGroupsUmaskAndEnvironmentWithSignalsAtTheirDefault() throws Exception {
    OwnAddressRowScenario run = scenario("L6");

    assertThat(run)
        .matches(ran -> !ran.value("db-groups")
            .equals(ran.value("caller-groups")))
        .matches(ran -> ran.has("groups=" + ran.value("caller-groups") + " umask=0002 "))
        .matches(ran -> ran.has("sigign=0000000000000000 sigblk=0000000000000000 "))
        .matches(ran -> !ran.starting("info: rule: ")
            .isEmpty() && ran.starting("info: rule: ")
            .stream()
            .allMatch(rule -> rule.endsWith(" umask=0002")))
        .matches(ran -> ran.starting("rule-status: ")
            .equals(List.of("rule-status: sigblk=0000000000000000 sigign=0000000000000000")))
        .matches(ran -> ran.has("canary=1"))
        .matches(ran -> ran.value("r-exit")
            .equals("0"));
  }

  @Test
  void handsTheCallsEverySupplementaryGroupTheCallerHolds() throws Exception {
    OwnAddressRowScenario run = scenario("L6-SUPP");
    List<String> caller = sorted(run.value("caller-groups"));

    assertThat(run.starting("info: stub: "))
        .isNotEmpty()
        .allMatch(stub -> caller.equals(sorted(stub.replaceFirst(".* groups=([0-9 ]+) umask=.*", "$1"))));
    assertThat(run.value("r-exit"))
        .isEqualTo("0");
  }

  @Test
  void copiesEachCallsOwnReportsAndNoEarlierOne() throws Exception {
    OwnAddressRowScenario run = scenario("L7");

    assertThat(run)
        .matches(ran -> ran.value("first")
            .strip()
            .equals("TEST-first.xml"))
        .matches(ran -> ran.value("second")
            .strip()
            .equals("TEST-second.xml"));
  }

  @Test
  void keepsaHupItsCallerIgnoredIgnored() throws Exception {
    OwnAddressRowScenario run = scenario("L8");

    assertThat(run)
        .matches(ran -> ran.value("hup-ignored")
            .equals("1"))
        .matches(ran -> ran.value("r-alive-after-hup")
            .equals("1"))
        .matches(ran -> ran.value("r-exit")
            .equals("0"));
  }

  @Test
  void freesTheLockOnlyAfterTheFamilyOfaRowWhoseSudoWasTermed() throws Exception {
    OwnAddressRowScenario run = scenario("L9");

    assertThat(run)
        .matches(ran -> ran.value("b-waiting")
            .equals("1"))
        .matches(ran -> ran.value("b-after-a")
            .equals("1"))
        .matches(ran -> ran.value("b-exit")
            .equals("0"));
  }

  @Test
  void refusesToHoldaNamespaceItIsNotPid1Of() throws Exception {
    OwnAddressRowScenario run = scenario("L10");

    assertThat(run)
        .matches(ran -> ran.value("guard-exit")
            .equals("1"))
        .matches(ran -> ran.has("not pid 1 of a pid namespace, refusing to run"))
        .matches(ran -> ran.value("canary-alive")
            .equals("1"));
  }

  @Test
  void givesTheCallsaPrivateStoreThatHidesTheHostsSessions() throws Exception {
    OwnAddressRowScenario run = scenario("L11");

    assertThat(run)
        .matches(ran -> ran.has("store=tmpfs/700 " + ran.value("uid") + " fake=0 "))
        .matches(ran -> !ran.starting("info: stub:")
            .isEmpty() && ran.starting("info: stub:")
            .stream()
            .allMatch(line -> line.contains(" lockfds=0 storefds=0 ")))
        .matches(ran -> ran.has("info: rule: lockfds=0 storefds=0 "))
        .matches(ran -> ran.value("r-exit")
            .equals("0"));
  }

  @Test
  void namesaStoreEntryNoOneLoadedAndUnloadsOnlyTheRowsOwnIds() throws Exception {
    OwnAddressRowScenario run = scenario("L12");

    assertThat(run)
        .matches(ran -> ran.value("r-exit")
            .equals("1"))
        .matches(ran -> ran.has("warden left session "))
        .matches(ran -> helperCalledForEvery(ran, " unload ", "info: dironly "))
        .matches(ran -> !ran.value("helper")
            .contains(FAKE));
  }

  @Test
  void failsAndNamesaLockOrOwnerFileWardenLeftInTheRowsStore() throws Exception {
    OwnAddressRowScenario run = scenario("L12-FILES");

    assertThat(run)
        .matches(ran -> ran.value("r-exit")
            .equals("1"))
        .matches(ran -> ids(ran, "info: session ")
            .stream()
            .anyMatch(id -> leftBoth(ran, id + ".lock", id + ".owner")))
        .matches(ran -> !ran.has("after the first call, "))
        .matches(ran -> !ran.value("helper")
            .contains(".lock") && !ran.value("helper")
            .contains(".owner"));
  }

  @Test
  void failsAndNamesaFirstCallsLeakTheSecondCallReclaimed() throws Exception {
    OwnAddressRowScenario run = scenario("L12-RECLAIMED");
    String first = run.value("first-id");

    assertThat(run)
        .matches(ran -> first.matches("[0-9a-f]{32}"))
        .matches(ran -> ran.has("after the first call, the row's store holds " + first + ", so the row fails"))
        .matches(ran -> ran.has("after the first call, profiles of session " + first
            + " are loaded, which were not when the row started, so the row fails"))
        .matches(ran -> ran.value("helper")
            .contains(" unload " + first + ";"))
        .matches(ran -> !ran.has("warden left ") && !ran.has("still loaded after its cleanup"))
        .matches(ran -> ran.value("r-exit")
            .equals("1"));
  }

  @Test
  void failsaRowWhoseProfileListCannotBeReadAtItsEnd() throws Exception {
    OwnAddressRowScenario run = scenario("L12-UNREADABLE");

    assertThat(run)
        .matches(ran -> ran.has("/sys/kernel/security/apparmor/profiles cannot be read after the drain, so the row fails"))
        .matches(ran -> ran.has("/sys/kernel/security/apparmor/profiles cannot be read after the cleanup, so the row fails"))
        .matches(ran -> !ran.has("after the first call, "))
        .matches(ran -> ran.value("r-exit")
            .equals("1"));
  }

  @Test
  void unloadsNothingFromaStoreItDidNotMount() throws Exception {
    OwnAddressRowScenario run = scenario("L12-REPLACED");

    assertThat(run)
        .matches(ran -> ran.has("the store is not the one this holder mounted, so nothing is unloaded"))
        .matches(ran -> !ran.value("helper")
            .contains(" unload abcdefabcdefabcdefabcdefabcdefab"));
  }

  @Test
  void unloadsaLeftSessionFromTheStoreItMountedAndStillHolds() throws Exception {
    OwnAddressRowScenario run = scenario("L12-KEPT");

    assertThat(run)
        .matches(ran -> ran.has("warden left session abcdefabcdefabcdefabcdefabcdefab"))
        .matches(ran -> ran.value("helper")
            .contains(" unload abcdefabcdefabcdefabcdefabcdefab"))
        .matches(ran -> !ran.has("the store is not the one this holder mounted"));
  }

  @Test
  void mountsThenStartsNoStepWhenItsRowEndedWhileWaitingOnTheLock() throws Exception {
    OwnAddressRowScenario run = scenario("L13");
    int mounted = run.index("private /tmp, /var/crash and store mounted");
    int nothing = run.index("the row's own process ended before the row started, so the row does nothing");

    assertThat(run)
        .matches(ran -> mounted >= 0 && nothing > mounted)
        .matches(ran -> ran.value("helper")
            .isEmpty());
  }

  @Test
  void failsaRowWhoseWorkerOrCallInitWasKilled() throws Exception {
    OwnAddressRowScenario run = scenario("L14");

    assertThat(run)
        .matches(ran -> ran.value("w-exit")
            .equals("1"))
        .matches(ran -> ran.value("c-exit")
            .equals("1"));
  }

  @Test
  void refusesaGroupsRecordThatIsNotTheCallersBeforeItMountsAnything() throws Exception {
    OwnAddressRowScenario run = scenario("L15");
    List<String> groups = run.starting("groups '");

    assertThat(groups)
        .hasSize(4);
    assertThat(groups.getFirst())
        .contains("exit=0 mounted=1 refused=0");
    assertThat(groups.subList(1, 4))
        .allMatch(line -> line.contains("mounted=0 refused=1"));
  }

  @Test
  void namesaCrashReportWrittenInsideTheRowAndWritesNoneOutsideIt() throws Exception {
    OwnAddressRowScenario run = scenario("L16");

    assertThat(run)
        .matches(ran -> ran.has("crash reports written inside the row, named only: own-address-row-stand-in.crash"))
        .matches(ran -> ran.value("outer-crash")
            .equals("0"));
  }

  @Test
  void failsAndNamesaSessionWardenLeftInTheRowsStore() throws Exception {
    OwnAddressRowScenario run = scenario("L17");

    assertThat(run)
        .matches(ran -> ran.value("r-exit")
            .equals("1"))
        .matches(ran -> ran.has("warden left session "))
        .matches(ran -> !ran.has("after the first call, "));
  }

  @Test
  void letsWardenSeeTheInstalledHelperInsideTheRow() throws Exception {
    OwnAddressRowScenario run = scenario("L18");

    assertThat(run)
        .matches(ran -> ran.has("info: ask=Optional.empty"));
  }

  @Test
  void keepsTheLockOutOfReachOfTheUserItIsFor() throws Exception {
    OwnAddressRowScenario run = scenario("L19");

    assertThat(run)
        .matches(ran -> ran.value("root-flock")
            .equals("yes"))
        .matches(ran -> ran.value("user-open")
            .equals("no") && ran.value("user-flock")
            .equals("no"))
        .matches(ran -> ran.value("r-exit")
            .equals("0"));
  }

  @Test
  void unloadsNoIdWhoseProfilesWereLoadedWhenTheRowStarted() throws Exception {
    OwnAddressRowScenario run = scenario("L20");

    assertThat(run)
        .matches(ran -> ran.has("warden left session " + FAKE2))
        .matches(ran -> !ran.value("helper")
            .contains("unload " + FAKE2))
        .matches(ran -> ran.value("r-exit")
            .equals("1"));
  }

  @Test
  void failsAndNamesProfilesLoadedDuringTheRowThatAreStillLoaded() throws Exception {
    OwnAddressRowScenario run = scenario("L21");

    assertThat(run)
        .matches(ran -> ran.has("profiles of session " + NEW + ", loaded during the row, are still loaded after its cleanup"))
        .matches(ran -> !ran.has("after the first call, "))
        .matches(ran -> ran.value("r-exit")
            .equals("1"));
  }

  @Test
  void escapesaCommandLineThatWouldForgeaLogLine() throws Exception {
    OwnAddressRowScenario run = scenario("L22");

    assertThat(run)
        .matches(ran -> ran.has("\\x0awarden left session forged-line"))
        .matches(ran -> ran.starting("log: warden left session forged-line")
            .isEmpty());
  }

  private static boolean helperCalledForEvery(OwnAddressRowScenario run, String call, String start) {
    List<String> ids = ids(run, start);
    String helper = run.value("helper");
    return !ids.isEmpty() && ids.stream()
        .allMatch(id -> helper.contains(call + id + ";"));
  }

  private static boolean leftBoth(OwnAddressRowScenario run, String lock, String owner) {
    return run.has("warden left " + lock + " in the row's store") && run.has("warden left " + owner + " in the row's store");
  }

  private static List<String> sorted(String groups) {
    return Stream.of(groups.split(" "))
        .sorted()
        .toList();
  }

  private static List<String> ids(OwnAddressRowScenario run, String start) {
    return run.starting(start)
        .stream()
        .map(line -> line.substring(start.length()))
        .toList();
  }

  private OwnAddressRowScenario scenario(String name) throws IOException, URISyntaxException {
    Path harness = Path.of(OwnAddressRowNamespaceEnforcementTest.class.getResource("own-address-row-harness.sh")
        .toURI());
    List<String> command = List.of("/bin/bash", harness.toString(), name, scratch.toString(), SCRIPTS.toString(),
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), System.getProperty("java.class.path"));
    Process started = TestProcesses.start(command, scratch, Map.of());
    SandboxExecResult result = TestProcesses.completed(started, SCENARIO_LIMIT, command);
    OwnAddressRowScenario run = new OwnAddressRowScenario(result.output()
        .lines()
        .toList());
    assertThat(run.starting("VOID"))
        .isEmpty();
    assertThat(run.value("outer-exit"))
        .isEqualTo("0");
    return run;
  }
}
