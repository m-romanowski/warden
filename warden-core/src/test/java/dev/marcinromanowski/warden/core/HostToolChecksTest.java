package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class HostToolChecksTest {

  private static final int UID = 1000;
  private static final String SHA = "b".repeat(64);
  private static final Path HELPER = AppArmorSessionPolicy.POLICY_HELPER;
  private static final int STICKY_WORLD_WRITABLE = 0b001_111_111_111;
  private static final int WORLD_WRITABLE = 0b111_111_111;

  @TempDir
  private Path scratch;

  @Test
  void floorWithItsLinkChainsPassesAndEveryToolKeepsTheSpellingGiven() {
    CheckedLinuxHostTools checked = check(floorTools(), ScriptedHostToolFacts.linuxFloor(), request());

    assertThat(List.of(checked.sudo(), checked.bwrap().given(), checked.socat().given(), checked.sleep().given(), checked.shell().given()))
        .containsExactly(Path.of("/usr/bin/sudo"), Path.of("/usr/bin/bwrap"), Path.of("/usr/bin/socat"), Path.of("/usr/bin/sleep"),
            Path.of("/bin/sh"));
    assertThat(List.of(checked.bwrap(), checked.socat(), checked.sleep(), checked.shell()))
        .allSatisfy(tool -> assertThat(tool.copiedSha256())
            .isEmpty());
  }

  @Test
  void relativeLinkResolvesFromTheLinksOwnDirectory() {
    WalkedHostTool walked = new HostToolCheck(ScriptedHostToolFacts.linuxFloor())
        .walk("sleep", Path.of("/usr/bin/sleep"), UID, HostToolContent.ELF_FILE);

    assertThat(walked.target())
        .isEqualTo(Path.of("/usr/lib/cargo/bin/sleep"));
    assertThat(walked.hops())
        .contains(Path.of("/usr/bin/sleep"), Path.of("/usr/lib"), Path.of("/usr/lib/cargo/bin/sleep"));
  }

  @Test
  void groupWritableDirectoryOnTheWayIsRefusedNamingIt() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .directory("/usr/lib/cargo", 0, 0b111_111_101);

    assertRefused(() -> check(floorTools(), facts, request()), "The host tool sudo at /usr/bin/sudo is refused: it passes through"
        + " /usr/lib/cargo, which a group or every user can write");
  }

  @Test
  void directoryAnotherUserOwnsIsRefusedNamingThatUser() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .directory("/opt", 0, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .directory("/opt/bob", 4242, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .program("/opt/bob/socat", 0, ScriptedHostToolFacts.ROOT_PROGRAM);
    LinuxHostTools tools = TestHostTools.with(floorTools(), "socat", Path.of("/opt/bob/socat"), SHA);

    assertRefused(() -> check(tools, facts, request()), "passes through /opt/bob, which uid 4242 owns");
  }

  @Test
  void linkTargetWhoseGrandparentTheUserOwnsIsRefusedThoughEveryHopOfTheSpellingIsRoots() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .directory("/home", 0, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .directory("/home/u", UID, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .directory("/home/u/tools", 0, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .program("/home/u/tools/socat", 0, ScriptedHostToolFacts.ROOT_PROGRAM)
        .link("/usr/bin/socat1", 0, "/home/u/tools/socat");

    assertRefused(() -> check(floorTools(), facts, request()), "The host tool socat at /usr/bin/socat is refused: it passes through"
        + " /home/u, which the launching uid 1000 owns, and no sha256 was given for it");
  }

  @ParameterizedTest
  @CsvSource({"65735546, fuse", "6969, nfs", "ff534d42, cifs", "fe534d42, smb2", "1021997, 9p", "c36400, ceph", "5346414f, afs",
      "6b414653, afs", "73757245, coda", "517b, smb", "bd00bd0, lustre", "47504653, gpfs", "20030528, orangefs", "19830326, beegfs"})
  void hopWhoseStatfsMagicIsOneThatCanReportAnyOwnerIsRefusedNamingItsType(String magic, String type) {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .magic("/usr/bin/bwrap", Long.parseLong(magic, 16));

    assertRefused(() -> check(floorTools(), facts, request()), "passes through /usr/bin/bwrap on a " + type + " (statfs magic 0x"
        + magic + ") file system");
  }

  @ParameterizedTest
  @CsvSource({"47504653, gpfs", "6969, nfs", "65735546, fuse"})
  void hopOnRemoteOrClusterFileSystemIsRefusedForToolTakenAsItIsAndTakenForToolCopiedBySha256(String magic, String type) {
    ScriptedHostToolFacts rootTree = ScriptedHostToolFacts.linuxFloor()
        .magic("/usr/bin/bwrap", Long.parseLong(magic, 16));
    ScriptedHostToolFacts usersTree = userTree()
        .magic("/home/u/tools/bwrap", Long.parseLong(magic, 16));
    ScriptedHostToolFacts sudoOnIt = ScriptedHostToolFacts.linuxFloor()
        .magic("/usr/lib/cargo/bin/sudo", Long.parseLong(magic, 16));

    assertRefused(() -> check(floorTools(), rootTree, request()), "The host tool bwrap at /usr/bin/bwrap is refused: it passes through"
        + " /usr/bin/bwrap on a " + type);
    assertRefused(() -> check(TestHostTools.with(floorTools(), "bwrap", Path.of("/usr/bin/bwrap"), SHA), sudoOnIt, request()),
        "The host tool sudo at /usr/bin/sudo is refused: it passes through /usr/lib/cargo/bin/sudo on a " + type);
    assertThat(List.of(check(TestHostTools.with(floorTools(), "bwrap", Path.of("/usr/bin/bwrap"), SHA), rootTree, request()).bwrap()
        .copiedSha256(), check(TestHostTools.with(floorTools(), "bwrap", Path.of("/home/u/tools/bwrap"), SHA), usersTree, request())
        .bwrap()
        .copiedSha256()))
        .containsOnly(Optional.of(SHA));
  }

  @Test
  void hopWhoseStatfsMagicIsAnyOtherPasses() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .magic("/usr/bin/bwrap", 0x5846_5342L);

    assertThat(check(floorTools(), facts, request()).bwrap()
        .given())
        .isEqualTo(Path.of("/usr/bin/bwrap"));
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void statfsReadsTheMagicOfProcAndSysfs() throws IOException {
    assertThat(List.of(HostToolFacts.ON_LINUX.fileSystem(Path.of("/proc")), HostToolFacts.ON_LINUX.fileSystem(Path.of("/sys"))))
        .containsExactly(new StatfsMagic(0x9FA0L), new StatfsMagic(0x6265_6572L));
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void statfsOfMissingPathIsRefusedNamingItsErrno() {
    assertThatThrownBy(() -> HostToolFacts.ON_LINUX.fileSystem(Path.of("/proc/warden-no-such-entry")))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("statfs of /proc/warden-no-such-entry failed with errno 2");
  }

  @Test
  void scriptGivenAsToolIsRefusedBecauseItsInterpreterWouldGoUnchecked() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .file("/usr/bin/bwrap", 0, ScriptedHostToolFacts.ROOT_PROGRAM, "#!/bin/sh\n".getBytes(StandardCharsets.US_ASCII));

    assertRefused(() -> check(floorTools(), facts, request()), "resolves to /usr/bin/bwrap, which is not an ELF program");
  }

  @Test
  void linkLoopIsRefusedAfterItsBound() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .link("/usr/bin/socat1", 0, "/usr/bin/socat");

    assertRefused(() -> check(floorTools(), facts, request()), "passes through more than " + HostToolCheck.MOST_LINK_HOPS
        + " symbolic links");
  }

  @Test
  void sudoThatIsNotSetuidRootIsRefusedAndSetuidRootPasses() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .program("/usr/lib/cargo/bin/sudo", 0, ScriptedHostToolFacts.ROOT_PROGRAM);

    assertRefused(() -> check(floorTools(), facts, request()), "resolves to /usr/lib/cargo/bin/sudo, which is not setuid root");
    assertThat(check(floorTools(), ScriptedHostToolFacts.linuxFloor(), request()).sudo())
        .isEqualTo(Path.of("/usr/bin/sudo"));
  }

  @Test
  void sudoTheUserCanRunButNotReadPassesOnItsSetuidRootStatAlone() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .unreadable("/usr/lib/cargo/bin/sudo");

    assertThat(check(floorTools(), facts, request()).sudo())
        .isEqualTo(Path.of("/usr/bin/sudo"));
  }

  @Test
  void shaGivenForToolInRootsTreeIsKeptSoTheCopyIsChecked() {
    LinuxHostTools tools = LinuxHostTools.builder()
        .sudo(Path.of("/usr/bin/sudo"))
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .copied("socat", SHA)
        .build();

    CheckedLinuxHostTools checked = check(tools, ScriptedHostToolFacts.linuxFloor(), request());

    assertThat(List.of(checked.socat()
        .copiedSha256(), checked.sleep()
        .copiedSha256()))
        .containsExactly(Optional.of(SHA), Optional.empty());
  }

  @Test
  void missingToolAndToolThatIsNotTrustedAndMissingHelperAndAlteredHelperEachHaveTheirReasonAndPath() {
    ScriptedHostToolFacts writable = ScriptedHostToolFacts.linuxFloor()
        .program("/usr/bin/bwrap", 0, WORLD_WRITABLE);
    final ScriptedHostToolFacts altered = ScriptedHostToolFacts.linuxFloor()
        .file(HELPER.toString(), 0, WORLD_WRITABLE, "#!/bin/sh\n".getBytes(StandardCharsets.US_ASCII));
    Path absent = Path.of("/opt/warden-no-such/socat");

    assertNotReady(() -> check(TestHostTools.withPath(floorTools(), "socat", absent), ScriptedHostToolFacts.linuxFloor(), request()),
        SandboxHostNotReadyReason.HOST_TOOL_MISSING, absent.getParent());
    assertNotReady(() -> check(floorTools(), writable, request()), SandboxHostNotReadyReason.HOST_TOOL_REFUSED,
        Path.of("/usr/bin/bwrap"));
    assertNotReady(() -> LinuxHostToolChecks.check(floorTools(), request(), ScriptedHostToolFacts.linuxFloor(), UID,
        Path.of("/usr/local/sbin/absent")), SandboxHostNotReadyReason.NOT_INSTALLED, Path.of("/usr/local/sbin/absent"));
    assertNotReady(() -> check(floorTools(), altered, request()), SandboxHostNotReadyReason.INSTALLATION_ALTERED, HELPER);
  }

  @ParameterizedTest
  @CsvSource({"/home/u/tools, 1000, 775, writable", "/home/u, 1000, 777, writable", "/home/u/tools, 4242, 755, owned",
      "/home/u/tools/bwrap, 1000, 775, writable"})
  void componentOfTheWayThatIsAtFaultIsThePathAndTheToolStaysInTheMessage(String fault, int owner, String mode, String why) {
    ScriptedHostToolFacts facts = userTree();
    int bits = Integer.parseInt(mode, 8);
    Path tool = Path.of("/home/u/tools/bwrap");
    if (fault.equals(tool.toString())) {
      facts.program(fault, owner, bits);
    } else {
      facts.directory(fault, owner, bits);
    }
    LinuxHostTools tools = TestHostTools.with(floorTools(), "bwrap", tool, SHA);

    assertNotReady(() -> check(tools, facts, request()), SandboxHostNotReadyReason.HOST_TOOL_REFUSED, Path.of(fault));
    assertRefused(() -> check(tools, facts, request()), "The host tool bwrap at " + tool + " is refused: it passes through " + fault
        + (why.equals("owned") ? ", which uid 4242 owns" : ", which a group or every user can write"));
  }

  @Test
  void componentOnRefusedFileSystemAndLinksTargetAndMissingLinkTargetAreThePath() {
    ScriptedHostToolFacts remote = ScriptedHostToolFacts.linuxFloor()
        .magic("/usr/lib/cargo", 0x6969L);
    final ScriptedHostToolFacts noProgram = ScriptedHostToolFacts.linuxFloor()
        .file("/usr/bin/socat1", 0, ScriptedHostToolFacts.ROOT_PROGRAM, "#!/bin/sh\n".getBytes(StandardCharsets.US_ASCII));
    final ScriptedHostToolFacts dangling = ScriptedHostToolFacts.linuxFloor()
        .link("/usr/bin/socat", 0, "/opt/gone/socat");

    assertNotReady(() -> check(floorTools(), remote, request()), SandboxHostNotReadyReason.HOST_TOOL_REFUSED,
        Path.of("/usr/lib/cargo"));
    assertNotReady(() -> check(floorTools(), noProgram, request()), SandboxHostNotReadyReason.HOST_TOOL_CHANGED,
        Path.of("/usr/bin/socat1"));
    assertNotReady(() -> check(floorTools(), dangling, request()), SandboxHostNotReadyReason.HOST_TOOL_MISSING, Path.of("/opt/gone"));
  }

  @Test
  void programThatOthersCanWriteIsRefusedAndTheSameOneWithOtherContentChanged() {
    Path tool = Path.of("/home/u/tools/bwrap");
    LinuxHostTools tools = TestHostTools.with(floorTools(), "bwrap", tool, SHA);
    ScriptedHostToolFacts open = userTree()
        .program(tool.toString(), UID, 0b111_111_101);
    ScriptedHostToolFacts script = userTree()
        .file(tool.toString(), UID, ScriptedHostToolFacts.ROOT_PROGRAM, "#!/bin/sh\n".getBytes(StandardCharsets.US_ASCII));
    ScriptedHostToolFacts notExecutable = userTree()
        .program(tool.toString(), UID, 0b110_100_100);
    ScriptedHostToolFacts directory = userTree()
        .directory(tool.toString(), UID, ScriptedHostToolFacts.ROOT_DIRECTORY);

    assertNotReady(() -> check(tools, open, request()), SandboxHostNotReadyReason.HOST_TOOL_REFUSED, tool);
    assertThat(List.of(script, notExecutable, directory))
        .allSatisfy(facts -> assertNotReady(() -> check(tools, facts, request()), SandboxHostNotReadyReason.HOST_TOOL_CHANGED, tool));
  }

  @Test
  void sudoWithoutItsSetuidBitChangedAndFileInThePlaceOfDirectoryOfTheHelpersPathIsRefused() {
    Path sudo = Path.of("/usr/lib/cargo/bin/sudo");
    ScriptedHostToolFacts plain = ScriptedHostToolFacts.linuxFloor()
        .program(sudo.toString(), 0, ScriptedHostToolFacts.ROOT_PROGRAM);
    ScriptedHostToolFacts fileInTheWay = ScriptedHostToolFacts.linuxFloor()
        .program("/usr/sbin", 0, ScriptedHostToolFacts.ROOT_PROGRAM);

    assertNotReady(() -> check(floorTools(), plain, request()), SandboxHostNotReadyReason.HOST_TOOL_CHANGED, sudo);
    assertNotReady(() -> check(floorTools(), fileInTheWay, request()), SandboxHostNotReadyReason.HOST_TOOL_REFUSED, Path.of("/usr/sbin"));
  }

  @Test
  void directoryThatGroupCanWriteIsRefusedWithTheWayOutAndStickyOneWithoutChmod() {
    ScriptedHostToolFacts grouped = userTree()
        .directory("/home/u/tools", UID, 0b111_111_101);
    ScriptedHostToolFacts sticky = userTree()
        .directory("/home/u/tools", UID, STICKY_WORLD_WRITABLE);
    LinuxHostTools tools = TestHostTools.with(floorTools(), "bwrap", Path.of("/home/u/tools/bwrap"), SHA);

    assertRefused(() -> check(tools, grouped, request()), "Take that write away with chmod go-w on it, or name a place whose directories"
        + " only their owner can write. A umask of 0002, which Ubuntu gives a user with a group of his own, makes such directories"
        + " and files. Nothing was started");
    assertThatThrownBy(() -> check(tools, sticky, request()))
        .isInstanceOf(SandboxHostNotReadyException.class)
        .hasMessageContaining("Name a place whose directories only their owner can write")
        .hasMessageNotContaining("chmod");
  }

  @Test
  void directoryAboveTheHelperThatGroupCanWriteIsRefusedToolWithoutTheAdviceOfTheInstallStep() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .directory("/usr/local", 0, 0b111_111_101);

    assertThatThrownBy(() -> check(floorTools(), facts, request()))
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(List.of(notReady.reason(), notReady.path()))
            .containsExactly(SandboxHostNotReadyReason.HOST_TOOL_REFUSED, Path.of("/usr/local")))
        .hasMessageStartingWith("The host tool policy helper at " + HELPER + " is refused: it passes through /usr/local, which a group")
        .hasMessageNotContaining("install step");
  }

  @Test
  void grantOfTheRequestOverToolIsNoHostThatIsNotReady() {
    LinuxHostTools tools = TestHostTools.with(floorTools(), "bwrap", Path.of("/home/u/tools/bwrap"), SHA);
    SandboxLaunchRequest mounted = builder()
        .pathMount(PathMount.readWrite(Path.of("/home/u/tools")))
        .build();
    SandboxLaunchRequest ruled = builder()
        .filesystemRule(FilesystemRule.exception(RulePath.literal("/home/u/tools/bwrap"), "the tool", AccessKind.READ,
            AccessKind.WRITE))
        .build();

    assertThat(List.of(requestAt(Path.of("/home/u")), mounted, ruled))
        .allSatisfy(request -> assertThat(catchThrowable(() -> check(tools, userTree(), request)))
            .isExactlyInstanceOf(SandboxEstablishmentException.class)
            .hasMessageContaining("lets the payload write"));
  }

  @Test
  void readThatFailedForPassingCauseStaysPlainAndDeniedOneIsRefusedTool() {
    ScriptedHostToolFacts denied = ScriptedHostToolFacts.linuxFloor()
        .unreadable("/usr/bin/bwrap");
    ScriptedHostToolFacts exhausted = ScriptedHostToolFacts.linuxFloor()
        .failingToRead("/usr/bin/bwrap", "Too many open files");
    ScriptedHostToolFacts exhaustedAtTheHelper = ScriptedHostToolFacts.linuxFloor()
        .failingToRead(HELPER.toString(), "Too many open files");

    assertNotReady(() -> check(floorTools(), denied, request()), SandboxHostNotReadyReason.HOST_TOOL_REFUSED,
        Path.of("/usr/bin/bwrap"));
    assertThat(List.of(exhausted, exhaustedAtTheHelper))
        .allSatisfy(facts -> assertThat(catchThrowable(() -> check(floorTools(), facts, request())))
            .isExactlyInstanceOf(SandboxEstablishmentException.class)
            .hasMessageContaining("Too many open files")
            .hasCauseInstanceOf(IOException.class));
  }

  @Test
  void copyWithAnotherSha256IsToolThatChanged() throws IOException {
    Path source = Files.writeString(scratch.resolve("source"), "tool");

    assertNotReady(() -> CopiedHostTool.copy("socat", source, scratch.resolve("copy"), SHA),
        SandboxHostNotReadyReason.HOST_TOOL_CHANGED, source);
  }

  @Test
  void helperNamingRelativeInterpreterIsRefused() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .file(HELPER.toString(), 0, ScriptedHostToolFacts.ROOT_PROGRAM, "#!sh\nexit 0\n".getBytes(StandardCharsets.US_ASCII));

    assertRefused(() -> check(floorTools(), facts, request()), "names the interpreter \"sh\", which is not an absolute path");
  }

  @Test
  void helperWhoseFirstLineHasNoEndIsRefused() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .file(HELPER.toString(), 0, ScriptedHostToolFacts.ROOT_PROGRAM, "#!/bin/sh".getBytes(StandardCharsets.US_ASCII));

    assertRefused(() -> check(floorTools(), facts, request()), "does not start with a #! line naming its interpreter");
  }

  @Test
  void helperPathDirectoriesAreTheOnesTheInstalledHelperSetsAsItsPath() throws IOException {
    String script = Files.readString(Path.of(System.getProperty("user.dir"))
        .resolveSibling("scripts")
        .resolve("install-apparmor-policy.sh"));
    List<String> assignments = script.lines()
        .filter(line -> line.startsWith("PATH="))
        .toList();

    assertThat(assignments)
        .hasSize(1);
    assertThat(java.util.Arrays.stream(assignments.getFirst()
            .substring("PATH=".length())
            .split(":"))
        .map(Path::of)
        .toList())
        .isEqualTo(LinuxHostToolChecks.HELPER_PATH_DIRECTORIES);
  }

  @Test
  void sudoInTreeTheUserOwnsIsRefusedEvenWithSetuidBit() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .directory("/home", 0, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .directory("/home/u", UID, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .program("/home/u/sudo", 0, ScriptedHostToolFacts.SETUID_PROGRAM);
    LinuxHostTools tools = new LinuxHostTools(Path.of("/home/u/sudo"), Path.of("/usr/bin/bwrap"), Path.of("/usr/bin/socat"),
        Path.of("/usr/bin/sleep"), Path.of("/bin/sh"), java.util.Map.of());

    assertRefused(() -> check(tools, facts, request()), "The host tool sudo at /home/u/sudo is refused: it passes through /home/u,"
        + " which the launching user owns, and this tool runs as root or decides what does");
  }

  @Test
  void helperWhoseInterpreterLiesInTreeTheUserOwnsIsRefused() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .directory("/home", 0, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .directory("/home/u", UID, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .program("/home/u/sh", UID, ScriptedHostToolFacts.ROOT_PROGRAM)
        .file(HELPER.toString(), 0, ScriptedHostToolFacts.ROOT_PROGRAM, "#!/home/u/sh -e\n".getBytes(StandardCharsets.US_ASCII));

    assertRefused(() -> check(floorTools(), facts, request()), "The host tool policy helper interpreter at /home/u/sh is refused");
  }

  @Test
  void helperThatIsNoScriptIsRefused() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .program(HELPER.toString(), 0, ScriptedHostToolFacts.ROOT_PROGRAM);

    assertRefused(() -> check(floorTools(), facts, request()), "which is not a script starting with #!");
  }

  @Test
  void directoryOnTheHelpersOwnPathThatTheUserOwnsIsRefused() {
    ScriptedHostToolFacts facts = ScriptedHostToolFacts.linuxFloor()
        .directory("/usr/sbin", UID, ScriptedHostToolFacts.ROOT_DIRECTORY);

    assertRefused(() -> check(floorTools(), facts, request()), "The host tool policy helper PATH directory at /usr/sbin is refused");
  }

  @Test
  void launchingAsRootIsRefusedAtOnce() {
    Throwable thrown = catchThrowable(() -> LinuxHostToolChecks.check(floorTools(), request(), ScriptedHostToolFacts.linuxFloor(), 0,
        HELPER));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("warden runs as uid 0, and on Linux it launches only as an ordinary user");
  }

  @Test
  void toolInTreeTheUserOwnsWithoutSha256IsRefusedAndWithSha256IsTakenForCopy() {
    ScriptedHostToolFacts facts = userTree();
    LinuxHostTools without = new LinuxHostTools(Path.of("/usr/bin/sudo"), Path.of("/home/u/tools/bwrap"), Path.of("/usr/bin/socat"),
        Path.of("/usr/bin/sleep"), Path.of("/bin/sh"), java.util.Map.of());

    assertRefused(() -> check(without, facts, request()), "and no sha256 was given for it");
    assertThat(check(TestHostTools.with(without, "bwrap", Path.of("/home/u/tools/bwrap"), SHA), facts, request()).bwrap()
        .copiedSha256())
        .contains(SHA);
  }

  @Test
  void toolInTreeTheUserOwnsUnderTheSandboxRootIsRefusedNamingTheRoot() {
    LinuxHostTools tools = TestHostTools.with(floorTools(), "bwrap", Path.of("/home/u/tools/bwrap"), SHA);

    assertRefused(() -> check(tools, userTree(), requestAt(Path.of("/home/u"))), "which the sandbox root /home/u lets the payload"
        + " write");
  }

  @Test
  void toolInTreeTheUserOwnsUnderReadWriteMountIsRefusedNamingTheMount() {
    LinuxHostTools tools = TestHostTools.with(floorTools(), "bwrap", Path.of("/home/u/tools/bwrap"), SHA);
    SandboxLaunchRequest request = builder()
        .pathMount(PathMount.readWrite(Path.of("/home/u/tools")))
        .build();

    assertRefused(() -> check(tools, userTree(), request), "which the read-write mount /home/u/tools lets the payload write");
  }

  @Test
  void toolInTreeTheUserOwnsUnderAnExceptionCarryingWriteIsRefusedAndReadOnlyRuleIsNot() {
    LinuxHostTools tools = TestHostTools.with(floorTools(), "bwrap", Path.of("/home/u/tools/bwrap"), SHA);
    SandboxLaunchRequest writing = builder()
        .filesystemRule(FilesystemRule.exception(RulePath.literal("/home/u/tools/bwrap"), "the tool", AccessKind.READ,
            AccessKind.WRITE))
        .build();
    SandboxLaunchRequest reading = builder()
        .filesystemRule(FilesystemRule.allow(RulePath.tree("/home/u"), "home", AccessKind.READ, AccessKind.EXECUTE))
        .build();

    assertRefused(() -> check(tools, userTree(), writing), "which the rule /home/u/tools/bwrap lets the payload write");
    assertThat(check(tools, userTree(), reading).bwrap()
        .copiedSha256())
        .contains(SHA);
  }

  @Test
  void copyWhoseBytesDifferFromTheSha256GivenIsRefusedAndMatchingCopyIsMade() throws IOException {
    Path source = Files.writeString(scratch.resolve("tool"), "tool bytes");
    String matching = PayloadLoader.sha256(Files.readAllBytes(source));

    Throwable refused = catchThrowable(() -> CopiedHostTool.copy("socat", source, scratch.resolve("wrong"), SHA));
    Path copied = CopiedHostTool.copy("socat", source, scratch.resolve("right"), matching);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("the bytes warden copied do not have the sha256 " + SHA + " the embedder gave")
        .hasMessageContaining("Never take a new sha256 over without knowing where the change comes from")
        .hasMessageNotContaining(matching);
    assertThat(Files.readString(copied))
        .isEqualTo("tool bytes");
    assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(copied)))
        .isEqualTo("r-xr-x---");
  }

  @Test
  void copyOfSourceThatGivesItsBytesOnceIsHashedOnTheBytesItWrote() throws Exception {
    Path source = scratch.resolve("once");
    assertThat(TestProcesses.run(List.of("/usr/bin/mkfifo", source.toString()))
        .exitCode())
        .isZero();
    String matching = PayloadLoader.sha256("tool bytes".getBytes(StandardCharsets.UTF_8));
    CompletableFuture<Path> writer = CompletableFuture.supplyAsync(() -> {
      try {
        return Files.writeString(source, "tool bytes");
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
    });

    Path copied = CopiedHostTool.copy("socat", source, scratch.resolve("copy"), matching);
    writer.get(10, TimeUnit.SECONDS);

    assertThat(Files.readString(copied))
        .isEqualTo("tool bytes");
  }

  @Test
  void copyMadeFromAnInterruptedThreadCompletesAndKeepsTheInterrupt() throws IOException {
    Path source = Files.writeString(scratch.resolve("interrupted-tool"), "tool bytes");
    String matching = PayloadLoader.sha256(Files.readAllBytes(source));

    Thread.currentThread()
        .interrupt();
    Throwable failed = catchThrowable(() -> CopiedHostTool.copy("sleep", source, scratch.resolve("interrupted-copy"), matching));
    boolean stillInterrupted = Thread.interrupted();

    assertThat(failed)
        .isNull();
    assertThat(stillInterrupted)
        .isTrue();
    assertThat(Files.readString(scratch.resolve("interrupted-copy")))
        .isEqualTo("tool bytes");
  }

  @Test
  void realFileTheUserOwnsInTreeTheRowControlsIsWalkedAsTheUsers() throws IOException {
    Path tree = controlledTree();
    Path tool = Files.copy(Path.of("/bin/sh"), tree.resolve("sh"));
    Files.setPosixFilePermissions(tool, PosixFilePermissions.fromString("r-xr-xr-x"));
    int uid = (int) Files.getAttribute(tool, "unix:uid");

    WalkedHostTool walked = asThisPlatformChecks(new ControlledTreeFacts(tree))
        .walk("shell", tool, uid, ownContent());

    assertThat(walked.rootOnly())
        .isFalse();
    assertThat(walked.ownedByTheUser())
        .contains(tree, tool);
  }

  @Test
  void realLinkTheUserMadeIntoRootsTreeIsWalkedAsTheUsersAndTheRealRootProgramIsRoots() throws IOException {
    Path tree = controlledTree();
    Path link = Files.createSymbolicLink(tree.resolve("true"), Path.of("/usr/bin/true"));
    int uid = (int) Files.getAttribute(tree, "unix:uid");
    HostToolCheck check = asThisPlatformChecks(new ControlledTreeFacts(tree));

    WalkedHostTool throughTheLink = check.walk("sleep", link, uid, ownContent());
    WalkedHostTool direct = check.walk("sleep", Path.of("/usr/bin/true"), uid, ownContent());

    assertThat(throughTheLink.ownedByTheUser())
        .contains(tree, link);
    assertThat(direct.rootOnly())
        .isTrue();
  }

  @Test
  void stickyRootDirectoryPassesBeforeEntryTheUserOwnsAndWithoutTheStickyBitTheSameWalkIsRefused() {
    ScriptedHostToolFacts sticky = withTemporaryDirectory(STICKY_WORLD_WRITABLE, UID);
    ScriptedHostToolFacts plain = withTemporaryDirectory(WORLD_WRITABLE, UID);
    HostToolCheck stickyCheck = new HostToolCheck(sticky);

    WalkedHostTool walked = stickyCheck.walk("bwrap", Path.of("/tmp/u/bwrap"), UID, HostToolContent.ELF_FILE);

    assertThat(walked.ownedByTheUser())
        .containsExactly(Path.of("/tmp/u"), Path.of("/tmp/u/bwrap"));
    assertRefused(() -> walkedToTheUsersBwrap(plain),
        "passes through /tmp, which a group or every user can write");
  }

  @Test
  void stickyRootDirectoryBeforeEntryAnotherUserOwnsIsRefusedNamingThatUser() {
    ScriptedHostToolFacts facts = withTemporaryDirectory(STICKY_WORLD_WRITABLE, 4242);

    assertRefused(() -> walkedToTheUsersBwrap(facts),
        "passes through /tmp/u, which uid 4242 owns");
  }

  @Test
  void stickyDirectoryAnotherUserOwnsIsRefusedWhereTheRootOwnedOnePasses() {
    ScriptedHostToolFacts foreign = withTemporaryDirectory(STICKY_WORLD_WRITABLE, UID)
        .directory("/tmp", 4242, STICKY_WORLD_WRITABLE);

    assertRefused(() -> walkedToTheUsersBwrap(foreign),
        "passes through /tmp, which a group or every user can write");
    assertThat(new HostToolCheck(withTemporaryDirectory(STICKY_WORLD_WRITABLE, UID))
        .walk("bwrap", Path.of("/tmp/u/bwrap"), UID, HostToolContent.ELF_FILE)
        .target())
        .isEqualTo(Path.of("/tmp/u/bwrap"));
  }

  @Test
  void helperPathEntryNamingFileIsRefusedWhereTheDirectoryPasses() {
    HostToolCheck check = new HostToolCheck(ScriptedHostToolFacts.linuxFloor());

    assertRefused(() -> check.walk("policy helper PATH directory", Path.of("/usr/bin/bwrap"), UID, HostToolContent.DIRECTORY),
        "resolves to /usr/bin/bwrap, which is not a directory");
    assertThat(check.walk("policy helper PATH directory", Path.of("/usr/bin"), UID, HostToolContent.DIRECTORY)
        .target())
        .isEqualTo(Path.of("/usr/bin"));
  }

  @Test
  void stickyDirectoryAsTheLastHopIsRefusedWhereRootsDirectoryPasses() {
    HostToolCheck check = new HostToolCheck(withTemporaryDirectory(STICKY_WORLD_WRITABLE, UID));

    assertRefused(() -> check.walk("policy helper PATH directory", Path.of("/tmp"), UID, HostToolContent.DIRECTORY),
        "passes through /tmp, which a group or every user can write");
    assertThat(check.walk("policy helper PATH directory", Path.of("/usr/bin"), UID, HostToolContent.DIRECTORY)
        .rootOnly())
        .isTrue();
  }

  @Test
  void realMissingDirectoryAndUnexecutableFileAreRefused() {
    HostToolCheck check = asThisPlatformChecks(TestHostTools.FACTS_OF_THIS_PLATFORM);

    assertRefused(() -> check.walk("socat", Path.of("/usr/bin/warden-no-such-tool"), UID, ownContent()), "passes through"
        + " /usr/bin/warden-no-such-tool, which does not exist");
    assertRefused(() -> check.walk("socat", Path.of("/usr/bin"), UID, ownContent()), "resolves to /usr/bin, which is not a regular"
        + " file");
    assertRefused(() -> check.walk("socat", Path.of("/etc/hosts"), UID, ownContent()), "which is not executable");
  }

  private static HostToolCheck asThisPlatformChecks(HostToolFacts facts) {
    HostToolCheck check = new HostToolCheck(facts);
    return CurrentPlatform.current()
        .startsWith("linux") ? check : check.onAnyFileSystem();
  }

  static HostToolContent ownContent() {
    return CurrentPlatform.current()
        .startsWith("linux") ? HostToolContent.ELF_FILE : HostToolContent.MACH_O_FILE;
  }

  private static WalkedHostTool walkedToTheUsersBwrap(HostToolFacts facts) {
    return new HostToolCheck(facts)
        .walk("bwrap", Path.of("/tmp/u/bwrap"), UID, HostToolContent.ELF_FILE);
  }

  private Path controlledTree() throws IOException {
    Path tree = Files.createDirectory(scratch.toRealPath()
        .resolve("tree"));
    Files.setPosixFilePermissions(tree, PosixFilePermissions.fromString("rwxr-xr-x"));
    return tree;
  }

  private static ScriptedHostToolFacts withTemporaryDirectory(int temporaryMode, int ownerOfTheEntry) {
    return ScriptedHostToolFacts.linuxFloor()
        .directory("/tmp", 0, temporaryMode)
        .directory("/tmp/u", ownerOfTheEntry, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .program("/tmp/u/bwrap", ownerOfTheEntry, ScriptedHostToolFacts.ROOT_PROGRAM);
  }

  private static ScriptedHostToolFacts userTree() {
    return ScriptedHostToolFacts.linuxFloor()
        .directory("/home", 0, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .directory("/home/u", UID, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .directory("/home/u/tools", UID, ScriptedHostToolFacts.ROOT_DIRECTORY)
        .program("/home/u/tools/bwrap", UID, ScriptedHostToolFacts.ROOT_PROGRAM);
  }

  private static CheckedLinuxHostTools check(LinuxHostTools tools, HostToolFacts facts, SandboxLaunchRequest request) {
    return LinuxHostToolChecks.check(tools, request, facts, UID, HELPER);
  }

  private static LinuxHostTools floorTools() {
    return LinuxHostTools.builder()
        .sudo(Path.of("/usr/bin/sudo"))
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .build();
  }

  private static SandboxLaunchRequest request() {
    return builder()
        .build();
  }

  private static SandboxLaunchRequest requestAt(Path root) {
    return SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(root)
        .logFile(Path.of("/tmp/warden-host-tools.log")
            .toFile())
        .build();
  }

  private static dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder builder() {
    return SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(Path.of("/srv/workspace"))
        .logFile(Path.of("/tmp/warden-host-tools.log")
            .toFile());
  }

  private static void assertNotReady(org.assertj.core.api.ThrowableAssert.ThrowingCallable call, SandboxHostNotReadyReason reason,
      Path path) {
    assertThatThrownBy(call)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> {
          assertThat(notReady.reason())
              .isEqualTo(reason);
          assertThat(notReady.path())
              .isEqualTo(path);
        });
  }

  private static void assertRefused(org.assertj.core.api.ThrowableAssert.ThrowingCallable call, String part) {
    assertThatThrownBy(call)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(part);
  }
}
