package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class LaunchHostToolsTest {

  private static final String SESSION = "0123456789abcdef0123456789abcdef";

  @TempDir
  private Path scratch;

  @Test
  void sudoIsStartedByThePathGivenWithNonInteractiveFlagForLoadAndUnload() {
    List<List<String>> started = new ArrayList<>();
    Path sudo = Path.of("/opt/root-only/sudo");

    PrivilegedProcesses.requireSuccess(PrivilegedProcesses.exitThroughInterrupts(sudo, AppArmorSessionPolicy.loadCommand(SESSION,
        SandboxTimeouts.defaults()), "body", SandboxTimeouts.defaults(), argv -> {
          started.add(argv);
          return endsOnItsInput();
        }));
    PrivilegedProcesses.exitThroughInterrupts(sudo, AppArmorSessionPolicy.unloadCommand(SESSION, 4000), "",
        SandboxTimeouts.defaults(), argv -> {
          started.add(argv);
          return endsOnItsInput();
        });

    assertThat(started)
        .containsExactly(List.of("/opt/root-only/sudo", "-n", "/usr/local/sbin/warden-apparmor-policy", "load", SESSION, "178000"),
            List.of("/opt/root-only/sudo", "-n", "/usr/local/sbin/warden-apparmor-policy", "unload", SESSION, "4000"));
  }

  @Test
  void loadedProfilesInEnforceModePassAndComplainModeOrMissingOneIsRefused() throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(SESSION);
    Path enforced = profiles("enforced", names, "enforce", "enforce", "enforce", "enforce");
    Path complaining = profiles("complaining", names, "enforce", "complain", "enforce", "enforce");
    Path missing = profiles("missing", names, "enforce", "enforce", "enforce", null);
    Path complainingDenies = profiles("complaining-denies", names, "enforce", "enforce", "complain", "enforce");
    Path missingDenies = profiles("missing-denies", names, "enforce", "enforce", null, "enforce");

    LoadedProfiles.requireEnforced(enforced, names);
    Throwable complain = catchThrowable(() -> LoadedProfiles.requireEnforced(complaining, names));
    Throwable absent = catchThrowable(() -> LoadedProfiles.requireEnforced(missing, names));
    Throwable complainDenies = catchThrowable(() -> LoadedProfiles.requireEnforced(complainingDenies, names));
    Throwable absentDenies = catchThrowable(() -> LoadedProfiles.requireEnforced(missingDenies, names));

    assertThat(complainDenies)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(names.deniesProfile() + " in complain mode, not enforce");
    assertThat(absentDenies)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("the kernel lists no profile " + names.deniesProfile());
    assertThat(complain)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("The kernel lists the session's profile " + names.unprivilegedProfile() + " in complain mode, not enforce, so no"
            + " sandbox is launched");
    assertThat(absent)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("the kernel lists no profile " + names.sessionProfile());
  }

  @Test
  void removedSessionPassesOnlyWhenTheKernelListsNoneOfItsProfiles() throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(SESSION);
    Path empty = profiles("removed", AppArmorSessionProfileNames.of("f".repeat(32)), "enforce", "enforce", "enforce",
        "enforce");
    Path left = profiles("left", names, null, "enforce", null, null);

    LoadedProfiles.requireAbsent(empty, names);
    Throwable thrown = catchThrowable(() -> LoadedProfiles.requireAbsent(left, names));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("The policy helper reported the session's policy removed, and the kernel still lists [" + names.unprivilegedProfile()
            + "]");
  }

  @Test
  void unreadableProfileListIsRefusedNamingIt() {
    Path absent = scratch.resolve("no-profiles");

    Throwable thrown = catchThrowable(() -> LoadedProfiles.requireEnforced(absent, AppArmorSessionProfileNames.of(SESSION)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("The kernel's list of loaded AppArmor profiles under " + absent + " cannot be read");
  }

  @Test
  void sweepGetsTheSudoOfTheLaunchThatTriggersIt() throws InterruptedException {
    List<Path> swept = new CopyOnWriteArrayList<>();
    BwrapSessionSweeps sweeps = new BwrapSessionSweeps(Duration.ZERO, (_, sudo) -> swept.add(sudo));

    sweeps.onOpen(_ -> {}, Path.of("/first/sudo"));
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    while (!swept.contains(Path.of("/second/sudo")) && System.nanoTime() - deadline < 0) {
      sweeps.onOpen(_ -> {}, Path.of("/second/sudo"));
      Thread.sleep(10);
    }

    assertThat(swept)
        .startsWith(Path.of("/first/sudo"))
        .contains(Path.of("/second/sudo"));
  }

  @Test
  void refusedToolLeavesTheLaunchHostUntouchedAndValidSetReachesIt() {
    List<String> calls = new CopyOnWriteArrayList<>();
    LinuxHostTools missing = LinuxHostTools.builder()
        .sudo(TestHostTools.SUDO)
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/opt/warden-no-such/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .build();
    BwrapLaunchHost host = recordingHost(calls);
    BwrapSandboxedProcessLauncher refusing = new BwrapSandboxedProcessLauncher(missing, _ -> {}, host,
        ScriptedHostToolFacts.linuxFloor(), () -> TestHostTools.ORDINARY_UID);
    BwrapSandboxedProcessLauncher valid = TestHostTools.trustedLauncher(_ -> {}, host);

    Throwable refused = catchThrowable(() -> refusing.launch(request()));
    List<String> afterTheRefusal = List.copyOf(calls);
    catchThrowable(() -> valid.launch(request()));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("The host tool socat at /opt/warden-no-such/socat is refused");
    assertThat(afterTheRefusal)
        .isEmpty();
    assertThat(calls)
        .startsWith("refuseWhereForbidden", "requireInstalled");
  }

  @Test
  void oneLauncherChecksTheToolsAgainAtItsNextLaunch() {
    List<String> calls = new CopyOnWriteArrayList<>();
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor();
    BwrapSandboxedProcessLauncher launcher = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {},
        recordingHost(calls), facts, () -> TestHostTools.ORDINARY_UID);

    Throwable first = catchThrowable(() -> launcher.launch(request()));
    final List<String> afterTheFirst = List.copyOf(calls);
    facts.directory("/usr/bin", 0, 0b111_111_101);
    Throwable second = catchThrowable(() -> launcher.launch(request()));

    assertThat(first)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("not installed here");
    assertThat(second)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("passes through /usr/bin, which a group or every user can write");
    assertThat(calls)
        .isEqualTo(afterTheFirst)
        .containsExactly("refuseWhereForbidden", "requireInstalled");
  }

  @Test
  void entryThatVanishesBetweenTheListingAndItsReadIsSkippedAndTheSessionsOwnFourAreStillRequired() throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(SESSION);
    Path enforced = profiles("vanished", names, "enforce", "enforce", "enforce", "enforce");
    Files.createDirectories(enforced.resolve("p.vanished"));
    Path missing = profiles("vanished-and-missing", names, "enforce", null, "enforce", "enforce");
    Files.createDirectories(missing.resolve("p.vanished"));

    LoadedProfiles.requireEnforced(enforced, names);
    LoadedProfiles.requireAbsent(enforced, AppArmorSessionProfileNames.of("f".repeat(32)));
    Throwable absent = catchThrowable(() -> LoadedProfiles.requireEnforced(missing, names));

    assertThat(absent)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("the kernel lists no profile " + names.unprivilegedProfile());
  }

  @Test
  void entryWhoseNameCannotBeReadStillRefusesNamingTheList() throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(SESSION);
    Path listed = profiles("unreadable", names, "enforce", "enforce", "enforce", "enforce");
    Path name = Files.writeString(Files.createDirectories(listed.resolve("p.unreadable"))
        .resolve("name"), "other\n");
    Files.setPosixFilePermissions(name, java.nio.file.attribute.PosixFilePermissions.fromString("---------"));

    Throwable thrown = catchThrowable(() -> LoadedProfiles.requireEnforced(listed, names));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("The kernel's list of loaded AppArmor profiles under " + listed + " cannot be read");
  }

  @Test
  void netstatStartedByItsQueryHoldsNoVariableOfThisJvm() throws IOException, InterruptedException {
    Path netstat = Files.writeString(scratch.resolve("netstat"), "#!/bin/sh\necho 'Proto Recv-Q Send-Q  Local Address          Foreign"
        + " Address        (state)'\nif env | grep -q '^HOME='; then echo 'tcp4 0 0 127.0.0.1.9 *.* LISTEN'; fi\n");
    Files.setPosixFilePermissions(netstat, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));

    List<PortListener> listening = new NetstatPortListeners(netstat, Duration.ofSeconds(10))
        .listeningOn(9);

    assertThat(listening)
        .isEmpty();
    assertThat(TestProcesses.run(List.of(netstat.toString()))
        .output())
        .contains("LISTEN");
  }

  @Test
  void linuxSetOnMacOsIsRefusedNamingTheSetToGive() {
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, SeatbeltServiceGrants.DECIDED,
        new StubSeatbeltLaunchHost(() -> {
          throw new IllegalStateException("started");
        }), TestHostTools.TRUSTED_FACTS);

    Throwable thrown = withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> launcher.launch(request())));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden runs on darwin-arm64 and was given LinuxHostTools. Give MacOsHostTools here. Nothing was started");
  }

  @Test
  void macOsSetOnLinuxIsRefusedNamingTheSetToGive() {
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(_ -> {}, new StubSeatbeltLaunchHost(() -> {
      throw new IllegalStateException("started");
    }));

    Throwable thrown = withPlatform("Linux", "aarch64", () -> catchThrowable(() -> launcher.launch(request())));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden runs on linux-arm64 and was given MacOsHostTools. Give LinuxHostTools here. Nothing was started");
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void macOsSetOnMacOsReachesTheStart() {
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost(() -> {
      throw new IllegalStateException("started");
    });
    OsSandboxedProcessLauncher launcher = TestHostTools.macOsLauncherWithoutOffLoopbackHolds(TestHostTools.macOs(), host,
        TestHostTools.TRUSTED_FACTS);

    Throwable thrown = withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> launcher.launch(request())));

    assertThat(thrown)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("started");
  }

  @Test
  void macOsToolOffTheReadOnlyRootStoreIsRefusedAndOnItPasses() {
    ScriptedHostToolFacts facts = macOsFloor();

    MacOsHostToolChecks.check(TestHostTools.macOs(), facts);
    facts.writableVolume("/usr/sbin/netstat");
    Throwable thrown = catchThrowable(() -> MacOsHostToolChecks.check(TestHostTools.macOs(), facts));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("The host tool netstat at /usr/sbin/netstat is refused: it passes through /usr/sbin/netstat, which is not"
            + " on the read-only volume mounted at /");
  }

  @Test
  void macOsToolThatDoesNotExistIsMissingAndOneOffTheReadOnlyRootStoreIsRefused() {
    MacOsHostTools absent = new MacOsHostTools(Path.of("/usr/bin/no-such-sandbox-exec"), Path.of("/usr/sbin/netstat"));
    ScriptedHostToolFacts writable = macOsFloor()
        .writableVolume("/usr/sbin/netstat");

    Throwable missing = catchThrowable(() -> MacOsHostToolChecks.check(absent, macOsFloor()));
    Throwable refused = catchThrowable(() -> MacOsHostToolChecks.check(TestHostTools.macOs(), writable));

    assertThat(missing)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(List.of(notReady.reason(), notReady.path()))
            .containsExactly(SandboxHostNotReadyReason.HOST_TOOL_MISSING, Path.of("/usr/bin/no-such-sandbox-exec")));
    assertThat(refused)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(List.of(notReady.reason(), notReady.path()))
            .containsExactly(SandboxHostNotReadyReason.HOST_TOOL_REFUSED, Path.of("/usr/sbin/netstat")));
  }

  @Test
  void macOsToolsOnTheReadOnlyRootStorePassWhateverFileSystemTypeTheirHopsWouldReport() {
    ScriptedHostToolFacts facts = macOsFloor()
        .magic("/", 0x6573_5546L);

    CheckedMacOsHostTools checked = MacOsHostToolChecks.check(TestHostTools.macOs(), facts);

    assertThat(List.of(checked.sandboxExec(), checked.netstat(), checked.getconf()))
        .containsExactly(Path.of("/usr/bin/sandbox-exec"), Path.of("/usr/sbin/netstat"), DarwinUserTemporaryDirectory.GETCONF);
  }

  @Test
  void macOsToolGivenThroughHopOffTheRootStoreIsRefusedThoughItsTargetLiesOnIt() {
    ScriptedHostToolFacts facts = macOsFloor()
        .directory("/opt", 0, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .link("/opt/sandbox-exec", 0, "/usr/bin/sandbox-exec")
        .writableVolume("/opt");
    MacOsHostTools throughOpt = new MacOsHostTools(Path.of("/opt/sandbox-exec"), Path.of("/usr/sbin/netstat"));

    Throwable thrown = catchThrowable(() -> MacOsHostToolChecks.check(throughOpt, facts));

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(notReady.path())
            .isEqualTo(Path.of("/opt")))
        .hasMessageContaining("The host tool sandboxExec at /opt/sandbox-exec is refused: it passes through /opt, which is not on the"
            + " read-only volume mounted at /");
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void macOsLaunchStartsTheWalkedTargetsOfToolsGivenThroughLinks() throws IOException {
    ScriptedHostToolFacts facts = macOsFloor()
        .link("/usr/bin/sandbox-exec-link", 0, "sandbox-exec")
        .link("/usr/sbin/netstat-link", 0, "netstat");
    MacOsHostTools throughLinks = new MacOsHostTools(Path.of("/usr/bin/sandbox-exec-link"), Path.of("/usr/sbin/netstat-link"));
    List<List<String>> commands = new CopyOnWriteArrayList<>();
    List<Path> forbiddenChecked = new CopyOnWriteArrayList<>();
    List<Path> polled = new CopyOnWriteArrayList<>();
    SeatbeltLaunchHost host = new SeatbeltLaunchHost() {
      @Override
      public void refuseWhereForbidden(Path sandboxExec) {
        forbiddenChecked.add(sandboxExec);
      }

      @Override
      public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
          LongConsumer enrollRoot) {
        commands.add(wrappedCommand);
        enrollRoot.accept(TestLaunchServices.ENROLLED_ROOT);
        return endsOnItsInput();
      }

      @Override
      public MacOsLaunchServices services() {
        return TestLaunchServices.stubbed();
      }

      @Override
      public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
        polled.add(netstat);
        return TestHostTools.netstat(timeouts);
      }

      @Override
      public Path userTemporaryDirectory(Path getconf, SandboxTimeouts timeouts) {
        return UserTemporaryDirectories.ofThisUser();
      }

      @Override
      public SeatbeltFilePlace filePlace(Path userTemporaryDirectory) {
        return UserTemporaryDirectories.filePlace();
      }
    };
    OsSandboxedProcessLauncher launcher = TestHostTools.macOsLauncherWithoutOffLoopbackHolds(throughLinks, host, facts);
    int controlPlane = SandboxedPayloadRows.freePort();

    Throwable failed = withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> launcher.launch(SandboxLaunchRequest.command(
            "/bin/true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(java.net.URI.create("http://127.0.0.1:" + controlPlane))
        .build())
        .close()));

    assertThat(failed)
        .isNull();
    assertThat(forbiddenChecked)
        .containsExactly(Path.of("/usr/bin/sandbox-exec"));
    assertThat(commands)
        .singleElement()
        .satisfies(command -> assertThat(command.getFirst())
            .isEqualTo("/usr/bin/sandbox-exec"));
    assertThat(polled)
        .isNotEmpty()
        .containsOnly(Path.of("/usr/sbin/netstat"));
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void rootStoreIsToldApartFromTheDataVolumeThatSharesItsDevice() throws IOException {
    Path data = Path.of("/System/Volumes/Data");

    assertThat(List.of(HostToolFacts.ON_MACOS.onTheReadOnlyRootStore(Path.of("/usr/bin")), HostToolFacts.ON_MACOS.onTheReadOnlyRootStore(
        data)))
        .containsExactly(true, false);
    assertThat(Files.getAttribute(data, "unix:dev"))
        .isEqualTo(Files.getAttribute(Path.of("/"), "unix:dev"));
  }

  @Test
  void toolOnTheSameStoreAsWritableRootIsNotOnTheReadOnlyRootStore() throws IOException {
    Path root = scratch.toRealPath();
    Path tool = Files.createFile(root.resolve("tool"));

    assertThat(new OnThisHostToolFacts(OnThisHostToolFacts::noStatfsMagicOnMacOs, root).onTheReadOnlyRootStore(tool))
        .isFalse();
    assertThat(List.of(Files.getFileStore(tool)
        .equals(Files.getFileStore(root)), Files.getFileStore(root)
        .isReadOnly()))
        .containsExactly(true, false);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void stockMacOsToolsPassTheRealChecks() {
    MacOsHostToolChecks.check(TestHostTools.macOs(), HostToolFacts.ON_MACOS);

    assertThat(Files.isExecutable(TestHostTools.macOs()
        .sandboxExec()))
        .isTrue();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void launchWhosePlaceBesideTheUserTemporaryDirectoryIsRefusedStartsNothingWhereTheUsersOwnPlaceStarts() throws IOException {
    Path above = UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();
    Path refusedTemporary = above.resolve("place/T");
    List<List<String>> refusedStarts = new CopyOnWriteArrayList<>();
    List<List<String>> starts = new CopyOnWriteArrayList<>();

    Throwable refused = withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> TestHostTools.trustedMacOsLauncher(_ -> {},
        temporaryAt(refusedTemporary, refusedStarts::add))
        .launch(request())));
    withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> TestHostTools.trustedMacOsLauncher(_ -> {}, temporaryAt(
        UserTemporaryDirectories.ofThisUser(), starts::add))
        .launch(request())));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden writes no file in the parent of DARWIN_USER_TEMP_DIR, because " + above + " is owned by "
            + UserTemporaryDirectories.launchingUser()
            .principal() + ", not by root, so that user could replace a directory on the way to warden's files. Nothing was started");
    assertThat(refusedStarts)
        .isEmpty();
    assertThat(starts)
        .hasSize(1);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void learntPlaceWhoseDirectoryAboveLaterFailsRefusesOnlyTheOverBudgetLaunchesAfterTheFailure() throws IOException {
    Path place = UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();
    Path root = scratch.toRealPath();
    Path hop = root.resolve("hop");
    Path temporary = hop.resolve(place.getFileName())
        .resolve("T");
    Files.createSymbolicLink(hop, place.getParent());
    List<List<String>> starts = new CopyOnWriteArrayList<>();
    SeatbeltLaunchHost host = learntAt(temporary, starts::add, new SeatbeltFilePlaces(SeatbeltFilePlace::learnt));

    Throwable learning = launchedThrough(host, request());
    Throwable overBudgetBefore = launchedThrough(host, OsSandboxedProcessLauncherReleaseTest.requestTooLargeForTheProfileAsText(root));
    Files.delete(hop);
    Files.createSymbolicLink(hop, place);
    Throwable small = launchedThrough(host, request());
    Throwable overBudgetAfter = launchedThrough(host, OsSandboxedProcessLauncherReleaseTest.requestTooLargeForTheProfileAsText(root));

    assertThat(List.of(learning, overBudgetBefore, small))
        .allSatisfy(started -> assertThat(started)
            .hasMessage("started"));
    assertThat(starts)
        .hasSize(3);
    assertThat(overBudgetAfter)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden writes no file in the parent of DARWIN_USER_TEMP_DIR, because " + place + " is owned by "
            + UserTemporaryDirectories.launchingUser()
            .principal() + ", not by root, so that user could replace a directory on the way to warden's files. Nothing was started");
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void launchWhoseUserTemporaryDirectoryIsDanglingLearnsTheUidBesideItAndStarts() throws IOException {
    Path place = UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();
    Path dangling = place.resolve("missing-temporary-" + System.nanoTime());
    final Set<String> before = SeatbeltProfileFiles.ofThisJvmIn(place);
    List<List<String>> starts = new CopyOnWriteArrayList<>();

    Throwable failed = withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> TestHostTools.trustedMacOsLauncher(_ -> {},
        temporaryAt(dangling, starts::add))
        .launch(request())));

    assertThat(failed)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("started");
    assertThat(starts)
        .hasSize(1);
    assertThat(SeatbeltProfileFiles.ofThisJvmIn(place))
        .isEqualTo(before);
    assertThat(dangling)
        .doesNotExist();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void profileGoesAsTextWhileItFitsAndNoFileIsWritten() {
    List<List<String>> commands = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = TestHostTools.macOsLauncherWithoutOffLoopbackHolds(TestHostTools.macOs(),
        recordingSeatbeltHost(commands), TestHostTools.TRUSTED_FACTS);

    withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> launcher.launch(request())));

    assertThat(commands)
        .singleElement()
        .satisfies(command -> {
          assertThat(List.of(command.getFirst(), SeatbeltArgv.flag(command)))
              .containsExactly("/usr/bin/sandbox-exec", "-p");
          assertThat(SeatbeltArgv.profile(command))
              .startsWith("(version 1)");
        });
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void profileTooLargeToGoAsTextGoesToOwnerOnlyFileBesideTheUsersTemporaryDirectoryWhichIsLeftAsItWas() throws IOException {
    List<List<String>> commands = new CopyOnWriteArrayList<>();
    List<String> modesAtTheStart = new CopyOnWriteArrayList<>();
    Path place = UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();
    Path temporary = Files.createTempDirectory(place, "warden-row-temporary-");
    Set<String> left;
    try {
      OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(_ -> {}, temporaryAt(temporary, command -> {
        commands.add(command);
        modesAtTheStart.add(modeOf(Path.of(SeatbeltArgv.profile(command))));
      }));
      withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> launcher.launch(OsSandboxedProcessLauncherReleaseTest
          .requestTooLargeForTheProfileAsText(scratch))));
      left = namesIn(temporary);
    } finally {
      removeTree(temporary);
    }
    Path profile = Path.of(SeatbeltArgv.profile(commands.getFirst()));

    assertThat(SeatbeltArgv.flag(commands.getFirst()))
        .isEqualTo("-f");
    assertThat(profile.getParent())
        .isEqualTo(place);
    assertThat(profile.getFileName()
        .toString())
        .matches("\\.warden-seatbelt-profile-" + uid() + "-" + ProcessHandle.current()
            .pid() + "-\\d+-[0-9a-f]{32}\\.sb");
    assertThat(modesAtTheStart)
        .containsExactly("rw-------");
    assertThat(profile)
        .doesNotExist();
    assertThat(left)
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void profileTooLargeToGoAsTextOnaThreadInterruptedOnceItsProxyStartedIsRefusedWithNoProfileWrittenAndKeepsItsInterrupt()
      throws IOException {
    List<String> profiles = new CopyOnWriteArrayList<>();
    RecordingSeatbeltHost recording = new RecordingSeatbeltHost(command -> profiles.add(SeatbeltArgv.profile(command)));
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(message -> {
      if (message.startsWith("proxy started port=")) {
        Thread.currentThread()
            .interrupt();
      }
    }, recording);
    Path temporary = UserTemporaryDirectories.ofThisUser();
    final Set<String> before = SeatbeltProfileFiles.ofThisJvmIn(temporary.getParent());
    Throwable[] refused = new Throwable[1];

    boolean keptInterrupt;
    try {
      withPlatform("Mac OS X", "aarch64", () -> refused[0] = catchThrowable(() -> launcher.launch(OsSandboxedProcessLauncherReleaseTest
          .requestTooLargeForTheProfileAsText(scratch))));
    } finally {
      keptInterrupt = Thread.interrupted();
    }

    assertThat(refused[0])
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasCauseInstanceOf(InterruptedException.class);
    assertThat(profiles)
        .isEmpty();
    assertThat(keptInterrupt)
        .isTrue();
    assertThat(SeatbeltProfileFiles.ofThisJvmIn(temporary.getParent()))
        .isEqualTo(before);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void profileTooLargeToGoAsTextStartsUnderWriteGrantOverItsPlaceWithTheProfileNameDeniedAfterTheGrant() {
    List<List<String>> commands = new CopyOnWriteArrayList<>();
    List<String> profiles = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(_ -> {}, new RecordingSeatbeltHost(command -> {
      commands.add(command);
      profiles.add(readable(Path.of(SeatbeltArgv.profile(command))));
    }));
    SandboxLaunchRequest base = OsSandboxedProcessLauncherReleaseTest.requestTooLargeForTheProfileAsText(scratch);
    SandboxLaunchRequest granting = SandboxLaunchRequest.command(base.command())
        .sandboxRoot(base.sandboxRoot())
        .logFile(base.logFile())
        .environment(base.environmentVariables())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(UserTemporaryDirectories.ofThisUser()
            .getParent()), "the grant over the place", AccessKind.READ, AccessKind.WRITE))
        .build();

    withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> launcher.launch(granting)));
    List<String> lines = profiles.getFirst()
        .lines()
        .toList();
    int deny = IntStream.range(0, lines.size())
        .filter(line -> lines.get(line)
            .startsWith("(deny file-write* file-write-acl") && lines.get(line)
            .contains("warden-seatbelt-profile-"))
        .findFirst()
        .orElse(-1);

    assertThat(commands)
        .singleElement()
        .satisfies(command -> assertThat(SeatbeltArgv.flag(command))
            .isEqualTo("-f"));
    assertThat(IntStream.range(0, lines.size())
        .filter(line -> lines.get(line)
            .endsWith("; the grant over the place"))
        .boxed()
        .toList())
        .isNotEmpty()
        .allSatisfy(grant -> assertThat(grant)
            .isLessThan(deny));
  }

  private int uid() throws IOException {
    return (int) Files.getAttribute(Files.createFile(scratch.resolve("owned-" + System.nanoTime())), "unix:uid",
        LinkOption.NOFOLLOW_LINKS);
  }

  private static void removeTree(Path directory) throws IOException {
    try (Stream<Path> entries = Files.walk(directory)) {
      for (Path entry : entries.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.delete(entry);
      }
    }
  }

  private static Set<String> namesIn(Path directory) throws IOException {
    if (!Files.isDirectory(directory)) {
      return Set.of();
    }
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .collect(Collectors.toSet());
    }
  }

  private static String modeOf(Path path) {
    try {
      return java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS));
    } catch (IOException unreadable) {
      return "unreadable: " + unreadable;
    }
  }

  private static String readable(Path path) {
    try {
      return Files.readString(path);
    } catch (IOException unreadable) {
      return "unreadable: " + unreadable;
    }
  }

  private Path profiles(String name, AppArmorSessionProfileNames names, String bwrapMode, String unprivilegedMode, String deniesMode,
      String sessionMode) throws IOException {
    Path directory = Files.createDirectories(scratch.resolve(name));
    int entry = 0;
    for (String[] profile : new String[][] {{names.bwrapProfile(), bwrapMode}, {names.unprivilegedProfile(), unprivilegedMode},
        {names.deniesProfile(), deniesMode}, {names.sessionProfile(), sessionMode}, {"unrelated-profile", "enforce"}}) {
      if (profile[1] == null) {
        continue;
      }
      Path at = Files.createDirectories(directory.resolve("p." + entry++));
      Files.writeString(at.resolve("name"), profile[0] + "\n");
      Files.writeString(at.resolve("mode"), profile[1] + "\n");
    }
    return directory;
  }

  private SandboxLaunchRequest request() {
    return SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();
  }

  private static Process endsOnItsInput() {
    try {
      return TestProcesses.start(List.of("/bin/sh", "-c", "cat > /dev/null"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  private static ScriptedHostToolFacts macOsFloor() {
    ScriptedHostToolFacts facts = new ScriptedHostToolFacts();
    for (String directory : new String[] {"/", "/usr", "/usr/bin", "/usr/sbin", "/bin"}) {
      facts.directory(directory, 0, ScriptedHostToolFacts.ROOT_DIRECTORY);
    }
    byte[] machO = {(byte) 0xCF, (byte) 0xFA, (byte) 0xED, (byte) 0xFE};
    MacOsHostToolChecks.SESSION_TOOLS.forEach(tool -> facts.file(tool.toString(), 0, ScriptedHostToolFacts.ROOT_PROGRAM, machO));
    return facts.file("/usr/bin/sandbox-exec", 0, ScriptedHostToolFacts.ROOT_PROGRAM, machO)
        .file("/usr/sbin/netstat", 0, ScriptedHostToolFacts.ROOT_PROGRAM, machO)
        .file(DarwinUserTemporaryDirectory.GETCONF.toString(), 0, ScriptedHostToolFacts.ROOT_PROGRAM, machO);
  }

  private static SeatbeltLaunchHost temporaryAt(Path temporary, Consumer<List<String>> started) {
    return learntAt(temporary, started, SeatbeltFilePlaces.OF_THIS_JVM);
  }

  private static SeatbeltLaunchHost learntAt(Path temporary, Consumer<List<String>> started, SeatbeltFilePlaces places) {
    RecordingSeatbeltHost recording = new RecordingSeatbeltHost(started);
    return new SeatbeltLaunchHost() {
      @Override
      public void refuseWhereForbidden(Path sandboxExec) {
        recording.refuseWhereForbidden(sandboxExec);
      }

      @Override
      public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
          LongConsumer enrollRoot) {
        return recording.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
      }

      @Override
      public MacOsLaunchServices services() {
        return recording.services();
      }

      @Override
      public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
        return recording.portListeners(timeouts, netstat);
      }

      @Override
      public Path userTemporaryDirectory(Path getconf, SandboxTimeouts timeouts) {
        return temporary;
      }

      @Override
      public SeatbeltFilePlace filePlace(Path userTemporaryDirectory) {
        return places.of(userTemporaryDirectory);
      }
    };
  }

  private static Throwable launchedThrough(SeatbeltLaunchHost host, SandboxLaunchRequest request) {
    return withPlatform("Mac OS X", "aarch64", () -> catchThrowable(() -> TestHostTools.trustedMacOsLauncher(_ -> {}, host)
        .launch(request)));
  }

  private static SeatbeltLaunchHost recordingSeatbeltHost(List<List<String>> commands) {
    return new RecordingSeatbeltHost(commands::add);
  }

  private static BwrapLaunchHost recordingHost(List<String> calls) {
    return new BwrapLaunchHost() {
      @Override
      public void refuseWhereForbidden() {
        calls.add("refuseWhereForbidden");
      }

      @Override
      public void requireInstalled() {
        calls.add("requireInstalled");
        throw new IllegalStateException("not installed here");
      }

      @Override
      public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
        calls.add("open");
        throw new IllegalStateException("not opened here");
      }

      @Override
      public void loadPolicy(SandboxLaunchRequest request, AppArmorSessionProfileNames names, BwrapSessionPaths sessionPaths,
          SpellingExpansion expansion, Path sudo) {
        calls.add("loadPolicy");
      }

      @Override
      public Process start(SandboxLaunchRequest request, List<String> argv) {
        calls.add("start");
        throw new IllegalStateException("not started here");
      }

      @Override
      public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics,
          SandboxTimeouts timeouts) {
        throw new IllegalStateException("not captured here");
      }

      @Override
      public ProcessView processView() {
        throw new IllegalStateException("not viewed here");
      }
    };
  }

  private static <T> T withPlatform(String osName, String osArch, Supplier<T> action) {
    String name = System.getProperty("os.name");
    String arch = System.getProperty("os.arch");
    System.setProperty("os.name", osName);
    System.setProperty("os.arch", osArch);
    try {
      return action.get();
    } finally {
      System.setProperty("os.name", name);
      System.setProperty("os.arch", arch);
    }
  }

}
