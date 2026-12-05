package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorExceptionContainmentEnforcementTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final String ABSENT = "absent";
  private static final String SEP = "---SEP---";
  private static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final String RAN = "PAYLOAD-RAN";
  private static final String CARVED = "CARVE-OUT-BYTES";
  private static final String DEVICE_BYTES = "00 00 00 00";

  @Test
  void carriesTheExceptionUnderTheRootReachedThroughLinkedAncestor() throws IOException {
    Path base = fixtureOutsideEveryPathTheNamespaceMountsOver("linked-ancestor");
    Path secrets = Files.createDirectories(base.resolve("real/ws/secrets"));
    Files.writeString(secrets.resolve("pub.txt"), CARVED);
    Files.writeString(secrets.resolve("priv.txt"), DECOY);
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Path root = base.resolve("mid/ws");
    Path carvedDirectory = root.resolve("secrets");
    String command = "cat " + carvedDirectory + "/pub.txt 2>&1; echo " + SEP + "; cat "
        + carvedDirectory + "/priv.txt 2>&1; echo " + SEP + "; echo " + RAN;
    List<FilesystemRule> denied = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace rw"),
        FilesystemRule.deny(RulePath.tree(carvedDirectory), "credentials", AccessKind.READ)
    );

    String[] control = run(root, command, denied)
        .split(SEP);
    List<FilesystemRule> carvedRules = withTheExceptionOn(denied, carvedDirectory.resolve("pub.txt"));
    String[] carved = run(root, command, carvedRules)
        .split(SEP);

    assertThat(control[0])
        .doesNotContain(CARVED);
    assertThat(carved[0])
        .contains(CARVED);
    assertThat(carved[1])
        .doesNotContain(DECOY);
  }

  @Test
  void refusesTheExceptionNamingSomethingThisLaunchBindsNothingOver() throws IOException {
    Path base = fixtureOutsideEveryPathTheNamespaceMountsOver("unbound-ancestor");
    Path secrets = Files.createDirectories(base.resolve("real/ws/secrets"));
    Files.writeString(secrets.resolve("pub.txt"), CARVED);
    Files.writeString(secrets.resolve("priv.txt"), DECOY);
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Path plainRoot = Files.createDirectories(base.resolve("plain/ws"));

    assertThat(List.of(base.resolve("mid/ws"), plainRoot))
        .allSatisfy(unbound -> {
          Path helper = unbound.getParent()
              .resolve("helper");
          List<FilesystemRule> workspaceOnly = List.of(
              FilesystemRule.allowReadWrite(RulePath.tree(unbound), "workspace rw, no execute")
          );
          assertThatCode(() -> run(unbound, "echo " + RAN, withTheExceptionOn(workspaceOnly, helper)))
              .isInstanceOf(SandboxRuleRejectedException.class)
              .hasMessageContaining("the namespace puts nothing at")
              .hasMessageContaining(helper.toString());
        });

    Path root = base.resolve("mid/ws");
    Path carvedDirectory = root.resolve("secrets");
    String command = "cat " + carvedDirectory + "/pub.txt 2>&1; echo " + SEP + "; echo " + RAN;
    List<FilesystemRule> inside = withTheExceptionOn(
        List.of(
            FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace rw"),
            FilesystemRule.deny(RulePath.tree(carvedDirectory), "credentials", AccessKind.READ)
        ),
        carvedDirectory.resolve("pub.txt")
    );

    String carved = run(root, command, inside);

    assertThat(carved)
        .contains(CARVED)
        .contains(RAN);
  }

  @ParameterizedTest
  @MethodSource("theBootstrapPathThisHostDoesNotHave")
  void refusesTheExceptionNamingTheBootstrapPathThisHostDoesNotHave(Path absent) throws IOException {
    Path base = fixtureOutsideEveryPathTheNamespaceMountsOver("absent-bootstrap");
    Path root = Files.createDirectories(base.resolve("ws"));
    List<FilesystemRule> workspaceOnly = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace rw, no execute")
    );
    String hijack = "cat /usr/bin/uname > " + absent + " 2>&1; chmod 755 " + absent + " 2>&1; "
        + absent + " -s 2>&1; echo " + SEP + "; echo " + RAN;

    assertThatCode(() -> run(root, hijack, withTheExceptionOn(workspaceOnly, absent)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("the namespace puts nothing at")
        .hasMessageContaining(absent.toString());

    String underTheTreeTheHostHas = run(
        root, "echo " + RAN,
        withTheExceptionOn(workspaceOnly, Path.of("/usr/share/warden-published-sample.txt"))
    );

    assertThat(underTheTreeTheHostHas)
        .contains(RAN);
  }

  private static Stream<Path> theBootstrapPathThisHostDoesNotHave() {
    return Stream.of(theFirstBootstrapPathInSortedOrderThisHostDoesNotHave());
  }

  private static Path theFirstBootstrapPathInSortedOrderThisHostDoesNotHave() {
    Map<Path, String> mountPoints = new TreeMap<>();
    for (Path mountPoint : BwrapArgvGenerator.pathsThisBootstrapMountsOver()) {
      mountPoints.put(mountPoint, stateOf(mountPoint));
    }
    assertThat(mountPoints)
        .containsValue(ABSENT);
    return mountPoints.entrySet()
        .stream()
        .filter(entry -> entry.getValue()
            .equals(ABSENT))
        .map(Map.Entry::getKey)
        .findFirst()
        .orElseThrow();
  }

  private static String stateOf(Path mountPoint) {
    if (BwrapArgvGenerator.pathsTheKernelFills()
        .contains(mountPoint)) {
      return "filled by the kernel";
    }
    return Files.exists(mountPoint) ? "present" : ABSENT;
  }

  @Test
  void carriesTheReadOnlyExceptionAtTheDeviceNodeTheNamespaceCreates() throws IOException {
    Path base = fixtureOutsideEveryPathTheNamespaceMountsOver("device-node");
    Path root = Files.createDirectories(base.resolve("ws"));
    String command = "head -c 4 /dev/zero 2>&1 | od -An -tx1 2>&1; echo " + SEP + "; echo " + RAN;
    List<FilesystemRule> denyOnly = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/zero"), "device blacklist", AccessKind.READ)
    );
    List<FilesystemRule> carvedBack = new ArrayList<>(denyOnly);
    carvedBack.add(FilesystemRule.exception(
        RulePath.literal(Path.of("/dev/zero")), "the zero device", AccessKind.READ
    ));

    String refused = run(root, command, denyOnly);
    String carved = run(root, command, List.copyOf(carvedBack));

    assertThat(refused)
        .doesNotContain(DEVICE_BYTES);
    assertThat(carved)
        .contains(DEVICE_BYTES)
        .contains(RAN);
    assertThatCode(() -> run(
        root, "echo " + RAN,
        withTheExceptionOn(denyOnly, Path.of("/dev/warden-free-helper"))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("at that name inside the sandbox is the kernel's");
  }

  @Test
  void carriesTheReadOnlyExceptionAtTheProcfsFileTheKernelFills() throws IOException {
    Path base = fixtureOutsideEveryPathTheNamespaceMountsOver("procfs-file");
    Path root = Files.createDirectories(base.resolve("ws"));
    String command = "head -n 1 /proc/1/status 2>&1; echo " + SEP + "; echo " + RAN;
    List<FilesystemRule> denyOnly = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/status"), "process metadata", AccessKind.READ)
    );
    List<FilesystemRule> carvedBack = new ArrayList<>(denyOnly);
    carvedBack.add(FilesystemRule.exception(
        RulePath.literal(Path.of("/proc/1/status")), "the namespace's own init", AccessKind.READ
    ));

    String refused = run(root, command, denyOnly);
    String carved = run(root, command, List.copyOf(carvedBack));

    assertThat(refused)
        .doesNotContain("Name:");
    assertThat(carved)
        .contains("Name:")
        .contains(RAN);
  }

  @Test
  void refusesTheOtherTasksMemoryWhileReachingItsOtherProcfsFiles() throws IOException {
    Path base = fixtureOutsideEveryPathTheNamespaceMountsOver("procfs-memory");
    Path root = Files.createDirectories(base.resolve("ws"));
    String command = "head -n 1 /proc/1/status 2>&1; echo STATUS_EXIT:$?;"
        + " ( : < /proc/1/mem ) 2>/dev/null; echo READ_EXIT:$?;"
        + " ( : > /proc/1/mem ) 2>/dev/null; echo WRITE_EXIT:$?;"
        + " ( : <> /proc/1/mem ) 2>/dev/null; echo BOTH_EXIT:$?; echo " + SEP + "; echo " + RAN;
    List<FilesystemRule> carvedBoth = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/status"), "process metadata", AccessKind.READ),
        FilesystemRule.deny(RulePath.glob("**/mem"), "process memory", AccessKind.READ),
        FilesystemRule.exception(
            RulePath.literal(Path.of("/proc/1/status")), "the init's status", AccessKind.READ
        ),
        FilesystemRule.exception(
            RulePath.literal(Path.of("/proc/1/mem")), "the init's memory",
            AccessKind.READ, AccessKind.WRITE
        )
    ));

    String body = AppArmorProfileGenerator.sessionProfileBody(
        "warden-ptrace-probe", List.copyOf(carvedBoth), Optional.empty(),
        Optional.empty(), BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );
    String both = run(root, command, List.copyOf(carvedBoth));

    assertThat(body)
        .contains("priority=1 allow /proc/1/mem rw,");
    assertThat(both)
        .contains("Name:")
        .contains("STATUS_EXIT:0");
    assertThat(both)
        .contains("READ_EXIT:")
        .doesNotContain("READ_EXIT:0")
        .contains("WRITE_EXIT:")
        .doesNotContain("WRITE_EXIT:0")
        .contains("BOTH_EXIT:")
        .doesNotContain("BOTH_EXIT:0")
        .contains(RAN);
  }

  @Test
  void carriesTheExceptionOverTheFileThePayloadWritesToScratch() throws IOException {
    Path base = fixtureOutsideEveryPathTheNamespaceMountsOver("scratch-carve-out");
    Path root = Files.createDirectories(base.resolve("ws"));
    Path carved = Path.of("/tmp/keep.key");
    String command = "echo " + DECOY + " > " + carved + " 2>&1; echo WRITE_EXIT:$?;"
        + " cat " + carved + " 2>&1; echo READ_EXIT:$?; echo " + SEP + "; echo " + RAN;
    List<FilesystemRule> denyOnly = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        FilesystemRule.allowReadWrite(RulePath.tree(Path.of("/tmp")), "scratch"),
        FilesystemRule.deny(RulePath.glob("**/*.key"), "key blacklist", AccessKind.READ)
    );
    List<FilesystemRule> carvedBack = new ArrayList<>(denyOnly);
    carvedBack.add(FilesystemRule.exception(
        RulePath.literal(carved), "the build's own key in scratch", AccessKind.READ
    ));

    List<FilesystemRule> withoutTheScratchAllow = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/*.key"), "key blacklist", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(carved), "the same carve-out", AccessKind.READ)
    );
    String refused = run(root, command, denyOnly);
    String handedBack = run(root, command, List.copyOf(carvedBack));

    assertThatCode(() -> run(root, command, withoutTheScratchAllow))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("no ALLOW of yours names with WRITE");

    assertThat(refused)
        .contains("WRITE_EXIT:0")
        .doesNotContain(DECOY);
    assertThat(handedBack)
        .contains("WRITE_EXIT:0")
        .contains(DECOY)
        .contains("READ_EXIT:0")
        .contains(RAN);
  }

  private static List<FilesystemRule> withTheExceptionOn(List<FilesystemRule> rules, Path carved) {
    FilesystemRule exception = new FilesystemRule(
        RulePath.literal(carved),
        Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE),
        Decision.ALLOW_EXCEPTION,
        "published sample"
    );
    List<FilesystemRule> withException = new ArrayList<>(rules);
    withException.add(exception);
    return List.copyOf(withException);
  }

  private static Path fixtureOutsideEveryPathTheNamespaceMountsOver(String name) throws IOException {
    Path base = Path.of(System.getProperty("user.dir"), "build", "tmp", "exception-containment", name);
    deleteRecursively(base);
    Files.createDirectories(base);
    return base.toRealPath();
  }

  private static void deleteRecursively(Path path) throws IOException {
    if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    try (Stream<Path> entries = Files.walk(path)) {
      for (Path entry : entries.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  private static String run(Path root, String command, List<FilesystemRule> rules) throws IOException {
    Path logFile = Files.createTempFile("exception-containment-", ".log");
    var builder = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(root)
        .logFile(logFile.toFile());
    for (FilesystemRule rule : rules) {
      builder = builder.filesystemRule(rule);
    }
    SandboxLaunchRequest request = builder.build();
    List<String> sessionsBefore = LinuxSessionState.sessionEntries();
    List<String> profilesBefore = LinuxSessionState.wardenProfiles();
    try {
      launchToCompletion(request);
      return Files.readString(logFile);
    } finally {
      Files.deleteIfExists(logFile);
      assertThat(LinuxSessionState.sessionEntries())
          .isSubsetOf(sessionsBefore);
      assertThat(LinuxSessionState.wardenProfiles())
          .isSubsetOf(profilesBefore);
    }
  }

  private static void launchToCompletion(SandboxLaunchRequest request) {
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    try (SandboxedProcess process = launcher.launch(request)) {
      process.waitFor(LAUNCH_TIMEOUT);
    }
  }
}
