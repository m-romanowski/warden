package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class HostToolsEnforcementTest {

  private static final Duration PROBE_LIMIT = Duration.ofSeconds(60);
  private static final List<String> PLANTED = List.of("sudo", "bwrap", "socat", "sleep");
  private static final int CONTROL_PLANE_PORT = 9879;

  @TempDir
  private Path scratch;

  @Test
  void stockToolsOfTheFloorPassTheChecksThroughTheirRealLinkChains() {
    CheckedLinuxHostTools checked = LinuxHostToolChecks.check(TestHostTools.linux(), request(scratch), HostToolFacts.ON_LINUX,
        AppArmorSessionPolicy.uidOfThisProcessOrRefuse(), AppArmorSessionPolicy.POLICY_HELPER);

    assertThat(List.of(checked.bwrap(), checked.socat(), checked.sleep(), checked.shell()))
        .allSatisfy(tool -> assertThat(tool.copiedSha256())
            .isEmpty());
  }

  @Test
  void toolsPlantedFirstOnTheJvmsPathAndInItsDirectoryNeverRunAndThePayloadRunsThroughTheRealOnes() throws Exception {
    Path root = scratch.toRealPath()
        .resolve("root");
    Path bin = Files.createDirectories(root.resolve("bin"));
    for (String tool : PLANTED) {
      plant(bin.resolve(tool), root.resolve("marker-bin-" + tool));
      plant(root.resolve(tool), root.resolve("marker-dot-" + tool));
    }
    plantProgram(bin.resolve("bwrap"), root.resolve("marker-bin-bwrap"));
    plantProgram(root.resolve("bwrap"), root.resolve("marker-dot-bwrap"));
    TestProcesses.run(List.of(bin.resolve("sleep")
        .toString()));
    TestProcesses.run(List.of(bin.resolve("bwrap")
        .toString()));
    boolean controlMarked = Files.exists(root.resolve("marker-bin-sleep")) && Files.exists(root.resolve("marker-bin-bwrap"));
    Files.delete(root.resolve("marker-bin-sleep"));
    Files.delete(root.resolve("marker-bin-bwrap"));
    byte[] plantedBwrapMagic = Arrays.copyOf(Files.readAllBytes(bin.resolve("bwrap")), 4);
    List<String> probe = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), HostToolsPathProbe.class.getName(),
        root.toString());

    String output = TestProcesses.completed(TestProcesses.start(probe, root, Map.of("PATH", bin + ":.:/usr/bin:/bin")), PROBE_LIMIT, probe)
        .output();
    System.out.println("OBSERVED " + output.strip() + " control marked " + controlMarked);

    assertThat(controlMarked)
        .isTrue();
    assertThat(plantedBwrapMagic)
        .containsExactly(0x7F, 'E', 'L', 'F');
    assertThat(output)
        .contains("run ended=true exit=Optional[0]");
    assertThat(root.resolve("payload-ran"))
        .exists();
    for (String tool : PLANTED) {
      assertThat(root.resolve("marker-bin-" + tool))
          .doesNotExist();
      assertThat(root.resolve("marker-dot-" + tool))
          .doesNotExist();
    }
  }

  @Test
  void linkTheUserMadeIntoRootsTreeIsRefusedWithoutSha256AndTheSameToolThroughRootsPathPasses() throws IOException {
    Path link = Files.createSymbolicLink(scratch.toRealPath()
        .resolve("socat"), Path.of("/usr/bin/socat"));
    LinuxHostTools throughTheLink = TestHostTools.withPath(TestHostTools.linux(), "socat", link);

    Throwable refused = catchThrowable(() -> LinuxHostToolChecks.check(throughTheLink, request(scratch), HostToolFacts.ON_LINUX,
        AppArmorSessionPolicy.uidOfThisProcessOrRefuse(), AppArmorSessionPolicy.POLICY_HELPER));
    CheckedLinuxHostTools direct = LinuxHostToolChecks.check(TestHostTools.linux(), request(scratch), HostToolFacts.ON_LINUX,
        AppArmorSessionPolicy.uidOfThisProcessOrRefuse(), AppArmorSessionPolicy.POLICY_HELPER);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("The host tool socat at " + link + " is refused")
        .hasMessageContaining("no sha256 was given for it");
    assertThat(direct.socat()
        .given())
        .isEqualTo(Path.of("/usr/bin/socat"));
  }

  @Test
  void groupWriteBitThatAnAclMaskShowsOnTheToolsDirectoryIsRefusedWhereTheSameDirectoryWithoutItPasses() throws IOException {
    Path tools = Files.createDirectories(scratch.toRealPath()
        .resolve("group-tools"));
    Files.setPosixFilePermissions(tools, PosixFilePermissions.fromString("rwxr-xr-x"));
    Path socat = Files.copy(Path.of("/usr/bin/socat")
        .toRealPath(), tools.resolve("socat"));
    LinuxHostTools copied = TestHostTools.with(TestHostTools.linux(), "socat", socat, PayloadLoader.sha256(Files.readAllBytes(socat)));
    int uid = AppArmorSessionPolicy.uidOfThisProcessOrRefuse();
    LinuxHostToolChecks.check(copied, request(scratch.resolve("elsewhere")), HostToolFacts.ON_LINUX, uid,
        AppArmorSessionPolicy.POLICY_HELPER);

    Files.setPosixFilePermissions(tools, PosixFilePermissions.fromString("rwxrwxr-x"));
    Throwable refused = catchThrowable(() -> LinuxHostToolChecks.check(copied, request(scratch.resolve("elsewhere")),
        HostToolFacts.ON_LINUX, uid, AppArmorSessionPolicy.POLICY_HELPER));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("passes through " + tools + ", which a group or every user can write");
  }

  @Test
  void plumbingRunsAndThePayloadStaysConfinedUnderDenyOnTheInstalledSocat() throws IOException {
    Path socat = Path.of("/usr/bin/socat")
        .toRealPath();
    Path deniedRoot = Files.createDirectories(scratch.toRealPath()
        .resolve("socat-denied"));
    Path openRoot = Files.createDirectories(scratch.toRealPath()
        .resolve("socat-open"));

    Optional<Integer> deniedExit = launched(socatProbe(deniedRoot, socat, true));
    Optional<Integer> openExit = launched(socatProbe(openRoot, socat, false));
    List<String> deniedLines = Files.readAllLines(deniedRoot.resolve("out"));
    List<String> openLines = Files.readAllLines(openRoot.resolve("out"));

    assertThat(deniedExit)
        .contains(0);
    assertThat(deniedLines)
        .containsExactly("installed refused", "bridge exit 126", "bridge size " + Files.size(socat), "read refused");
    assertThat(openExit)
        .contains(0);
    assertThat(openLines)
        .containsExactly("installed ran", "bridge exit 126", "bridge size " + Files.size(socat), "read ran");
  }

  @Test
  void toolOnFuseMountTheUserMadeIsRefusedNamingItsType() throws IOException {
    Path upper = Files.createDirectories(scratch.resolve("upper"));
    Path work = Files.createDirectories(scratch.resolve("work"));
    Path mounted = Files.createDirectories(scratch.resolve("mounted"));
    Path installed = Path.of("/usr/local/bin/fuse-overlayfs");
    String overlay = Files.exists(installed) ? installed.toString() : "/usr/bin/fuse-overlayfs";
    TestProcesses.run(List.of(overlay, "-o", "lowerdir=/usr/bin,upperdir=" + upper + ",workdir=" + work,
        mounted.toString()));
    try {
      Path socat = mounted.toRealPath()
          .resolve("socat1");
      LinuxHostTools onFuse = TestHostTools.withPath(TestHostTools.linux(), "socat", socat);

      Throwable refused = catchThrowable(() -> LinuxHostToolChecks.check(onFuse, request(scratch.resolve("elsewhere")),
          HostToolFacts.ON_LINUX, AppArmorSessionPolicy.uidOfThisProcessOrRefuse(), AppArmorSessionPolicy.POLICY_HELPER));

      assertThat(Files.getOwner(socat)
          .getName())
          .isEqualTo("root");
      assertThat(refused)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("file system, which can report any owner");
    } finally {
      TestProcesses.run(List.of("/usr/bin/fusermount3", "-u", mounted.toString()));
    }
  }

  @Test
  void sudoStartedByThePrivilegedStartHoldsNoVariableOfThisJvm() throws IOException, InterruptedException {
    Path sudo = Files.writeString(scratch.resolve("sudo-stand-in"), "#!/bin/sh\nif env | grep -q '^HOME='; then echo inherited; else echo"
        + " empty; fi\n");
    Files.setPosixFilePermissions(sudo, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));

    Process started = PrivilegedProcesses.start(List.of(sudo.toString()));
    String output = new String(started.getInputStream()
        .readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
    started.waitFor();

    assertThat(output)
        .isEqualTo("empty\n");
    assertThat(TestProcesses.run(List.of(sudo.toString()))
        .output())
        .isEqualTo("inherited\n");
  }

  private static SandboxLaunchRequest socatProbe(Path root, Path socat, boolean denySocat) {
    Path out = root.resolve("out");
    String bridge = AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/" + BwrapSessionPaths.SOCAT_FILE_NAME;
    String script = "if " + socat + " -V > /dev/null 2>&1; then echo installed ran; else echo installed refused; fi > '" + out + "';"
        + " " + bridge + " -V > /dev/null 2>&1; echo \"bridge exit $?\" >> '" + out + "'; echo \"bridge size $(/usr/bin/stat -L -c %s "
        + bridge + ")\" >> '" + out + "'; if /bin/cat " + socat + " > /dev/null 2>&1; then echo read ran; else echo read refused; fi >> '"
        + out + "'";
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolveSibling(root.getFileName() + ".log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:" + CONTROL_PLANE_PORT))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE));
    if (denySocat) {
      builder.filesystemRule(FilesystemRule.deny(RulePath.literal(socat), "the installed socat", AccessKind.READ, AccessKind.EXECUTE));
    }
    return builder.build();
  }

  private static Optional<Integer> launched(SandboxLaunchRequest request) throws IOException {
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, new KernelBwrapLaunchHost())
        .launch(request)) {
      process.waitFor(PROBE_LIMIT);
      return process.exitCode();
    }
  }

  private static void plantProgram(Path file, Path marker) throws IOException {
    Path built = ServiceRoutes.compile(Files.createTempDirectory(file.getParent(), "planted-"), "program", "#include <stdio.h>\n"
        + "int main(void) {\n  FILE *marker = fopen(\"" + marker + "\", \"w\");\n  if (marker) {\n    fputs(\"planted\\n\", marker);\n"
        + "  }\n  return 0;\n}\n");
    Files.move(built, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rwxr-xr-x"));
  }

  private static void plant(Path file, Path marker) throws IOException {
    Files.writeString(file, "#!/bin/sh\necho planted > '" + marker + "'\n");
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rwxr-xr-x"));
  }

  private static SandboxLaunchRequest request(Path root) {
    return SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(root)
        .logFile(root.resolveSibling("host-tools.log")
            .toFile())
        .build();
  }
}
