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
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorResolvedSpellingEnforcementTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final String SEP = "---SEP---";
  private static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final String RAN = "PAYLOAD-RAN";
  private static final String LIVE = "GRANT-IS-LIVE";

  @Test
  void refusesTheWorkspaceFileThroughEveryNameThatReachesIt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("public.txt"), "GRANT-IS-LIVE");
    Files.createSymbolicLink(base.resolve("link"), real);
    String command = "cat " + base + "/link/secret.txt 2>&1; echo " + SEP + "; cat " + real
        + "/secret.txt 2>&1; echo " + SEP + "; cat " + real + "/public.txt 2>&1; echo " + SEP
        + "; echo " + RAN;

    String output = run(base, command, List.of(
        allowRead(RulePath.tree(base)),
        FilesystemRule.deny(RulePath.literal(base.resolve("link/secret.txt")), "credential", AccessKind.READ)
    ));

    String[] parts = output.split(SEP);
    assertThat(output)
        .contains(RAN);
    assertThat(parts[2])
        .contains("GRANT-IS-LIVE");
    assertThat(parts[0])
        .doesNotContain(DECOY);
    assertThat(parts[1])
        .doesNotContain(DECOY);
  }

  @Test
  void refusesTheDistributionFileUnderEveryNameItsBindsGiveIt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("public.txt"), "GRANT-IS-LIVE");
    String command = "cat /etc/os-release 2>&1; echo " + SEP + "; cat /usr/lib/os-release 2>&1;"
        + " echo " + SEP + "; cat /lib/os-release 2>&1; echo " + SEP + "; cat " + base
        + "/public.txt 2>&1; echo " + SEP + "; echo " + RAN;

    String output = run(base, command, List.of(
        allowRead(RulePath.tree(base)),
        FilesystemRule.deny(RulePath.literal("/etc/os-release"), "distribution identity", AccessKind.READ)
    ));

    String[] parts = output.split(SEP);
    assertThat(output)
        .contains(RAN);
    assertThat(parts[3])
        .contains("GRANT-IS-LIVE");
    assertThat(parts[0])
        .doesNotContain("Ubuntu");
    assertThat(parts[1])
        .doesNotContain("Ubuntu");
    assertThat(parts[2])
        .doesNotContain("Ubuntu");
  }

  @Test
  void refusesTheLaunchWhenPathComponentWillNotResolve(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Path outer = Files.createDirectory(base.resolve("outer"));
    Files.createSymbolicLink(outer.resolve("link"), real);
    Files.setPosixFilePermissions(outer, Set.of());

    try {
      assertThatCode(() -> run(base, "echo " + RAN, List.of(
          allowRead(RulePath.tree(base)),
          FilesystemRule.deny(RulePath.literal(outer.resolve("link/secret.txt")), "credential", AccessKind.READ)
      )))
          .isInstanceOf(SandboxRuleRejectedException.class)
          .hasMessageContaining("will not resolve");
    } finally {
      Files.setPosixFilePermissions(outer, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  void refusesPlantingLinkAtPinnedAncestor(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    Files.writeString(elsewhere.resolve("key"), DECOY);
    Path pinned = base.resolve("vault");
    String command = "ln -s " + elsewhere + " " + pinned + " 2>&1; echo " + SEP
        + "; ln -s " + elsewhere + " " + base + "/unpinned 2>&1; echo " + SEP + "; echo " + RAN;

    String output = run(base, command, List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(base), "workspace rw"),
        FilesystemRule.deny(RulePath.literal(pinned.resolve("key")), "credential", AccessKind.READ)
    ));

    String[] parts = output.split(SEP);
    assertThat(output)
        .contains(RAN);
    assertThat(base.resolve("unpinned"))
        .existsNoFollowLinks();
    assertThat(parts[0])
        .contains("Permission denied");
    assertThat(pinned)
        .doesNotExist();
  }

  @Test
  void refusesPlantingLinkAtTheExactNameDenied(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    Path denied = base.resolve("credentials.env");
    Path unpinned = base.resolve("ordinary.env");
    String command = "ln -s " + elsewhere + " " + denied + " 2>&1; echo " + SEP
        + "; ln -s " + elsewhere + " " + unpinned + " 2>&1; echo " + SEP + "; echo " + RAN;

    String output = run(base, command, List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(base), "workspace rw"),
        FilesystemRule.deny(RulePath.literal(denied), "credential", AccessKind.READ)
    ));

    String[] parts = output.split(SEP);
    assertThat(output)
        .contains(RAN);
    assertThat(unpinned)
        .existsNoFollowLinks();
    assertThat(parts[0])
        .contains("Permission denied");
    assertThat(denied)
        .doesNotExist();
  }

  @Test
  void refusesTheToolUnderEveryNameTheBootstrapGivesIt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("public.txt"), "GRANT-IS-LIVE");
    String command = "wc -c /usr/bin/env 2>&1; echo " + SEP + "; wc -c /bin/env 2>&1; echo " + SEP
        + "; cat " + base + "/public.txt 2>&1; echo " + SEP + "; echo " + RAN;

    String output = run(base, command, List.of(
        allowRead(RulePath.tree(base)),
        FilesystemRule.deny(RulePath.literal("/usr/bin/env"), "no env", AccessKind.READ, AccessKind.EXECUTE)
    ));

    String[] parts = output.split(SEP);
    assertThat(output)
        .contains(RAN);
    assertThat(parts[2])
        .contains("GRANT-IS-LIVE");
    assertThat(parts[0])
        .contains("denied");
    assertThat(parts[1])
        .contains("denied");
  }

  @Test
  void carriesTheExceptionSpelledAtSymlinkedSandboxRoot(@TempDir Path raw) throws IOException {
    Path outer = raw.toRealPath();
    Path real = Files.createDirectories(outer.resolve("real/secrets"));
    Files.writeString(real.resolve("pub.txt"), "CARVE-OUT-BYTES");
    Files.writeString(real.resolve("priv.txt"), DECOY);
    Path root = outer.resolve("link");
    Files.createSymbolicLink(root, outer.resolve("real"));
    Path secrets = root.resolve("secrets");
    String command = "cat " + secrets + "/pub.txt 2>&1; echo " + SEP + "; cat " + secrets
        + "/priv.txt 2>&1; echo " + SEP + "; echo " + RAN;

    String output = runRooted(root, command, List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace rw"),
        FilesystemRule.deny(RulePath.tree(secrets), "credentials", AccessKind.READ),
        new FilesystemRule(
            RulePath.literal(secrets.resolve("pub.txt")), Set.of(AccessKind.READ),
            Decision.ALLOW_EXCEPTION, "published sample"
        )
    ));

    String[] parts = output.split(SEP);
    assertThat(output)
        .contains(RAN);
    assertThat(parts[0])
        .contains("CARVE-OUT-BYTES");
    assertThat(parts[1])
        .doesNotContain(DECOY);
  }

  private static FilesystemRule allowRead(RulePath target) {
    return FilesystemRule.allow(target, "workspace", AccessKind.READ);
  }

  @Test
  void carriesTheDenyWhicheverSpellingOfTheObjectTheCallerWrote(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path secrets = Files.createDirectories(base.resolve("real/ws/secrets"));
    Files.writeString(secrets.resolve("secret.txt"), DECOY);
    Files.createSymbolicLink(secrets.resolve("alias"), Path.of("secret.txt"));
    Files.writeString(base.resolve("real/ws/granted.txt"), LIVE);
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("alt"), base.resolve("real"));
    Path root = base.resolve("mid/ws");
    Path throughTheRoot = root.resolve("secrets/secret.txt");
    Path throughTheResolvedName = base.resolve("real/ws/secrets/secret.txt");
    FilesystemRule workspace = FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace");
    Map<String, FilesystemRule> spellings = new LinkedHashMap<>();
    spellings.put("the caller's own spelling of the root", denyRead(RulePath.literal(throughTheRoot)));
    spellings.put("the name this machine resolves that to",
        denyRead(RulePath.literal(throughTheResolvedName)));
    spellings.put("a leaf that is itself a link",
        denyRead(RulePath.literal(root.resolve("secrets/alias"))));
    spellings.put("a second alias of the same directory",
        denyRead(RulePath.literal(base.resolve("alt/ws/secrets/secret.txt"))));
    spellings.put("the subtree at the resolved name",
        denyRead(RulePath.tree(base.resolve("real/ws/secrets"))));

    String withoutAnyDeny = runRooted(root, readsTheDeniedFileAndTheLiveControlBesideIt(root), List.of(workspace));

    assertThat(withoutAnyDeny)
        .contains(DECOY)
        .contains(LIVE)
        .contains(RAN);
    assertThat(spellings.entrySet())
        .allSatisfy(spelling -> assertThat(runRooted(
                root, readsTheDeniedFileAndTheLiveControlBesideIt(root), List.of(workspace, spelling.getValue())
            ))
            .doesNotContain(DECOY)
            .contains(LIVE)
            .contains(RAN));
  }

  @Test
  void carriesTheSubtreeDenyOverTheRegionThatContainsTheRoot(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path secrets = Files.createDirectories(base.resolve("real/ws/secrets"));
    Files.writeString(secrets.resolve("secret.txt"), DECOY);
    Files.writeString(base.resolve("real/ws/granted.txt"), LIVE);
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("outer"), base.resolve("mid"));
    Path root = base.resolve("outer/ws");
    String command = readsTheDeniedFileAndTheLiveControlBesideIt(root);
    FilesystemRule workspace = FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace");

    String withoutAnyDeny = runRooted(root, command, List.of(workspace));

    assertThat(withoutAnyDeny)
        .contains(DECOY)
        .contains(LIVE)
        .contains(RAN);
    assertThat(List.of(base.resolve("real"), base.resolve("mid")))
        .allSatisfy(region -> assertThat(runRooted(root, command, List.of(workspace, denyRead(RulePath.tree(region)))))
            .doesNotContain(DECOY)
            .doesNotContain(LIVE)
            .contains(RAN));
    String directChildren = runRooted(root, command, List.of(
        workspace,
        denyRead(RulePath.glob(RulePath.quote(base.resolve("real")
            .toString()) + "/*"))
    ));

    assertThat(directChildren)
        .contains(DECOY)
        .contains(LIVE)
        .contains(RAN);
    String recursiveSegment = runRooted(root, command, List.of(
        workspace,
        denyRead(RulePath.glob(RulePath.quote(base.resolve("real")
            .toString()) + "/ws**"))
    ));

    assertThat(recursiveSegment)
        .doesNotContain(DECOY)
        .doesNotContain(LIVE)
        .contains(RAN);
    String unreachableSegment = runRooted(root, command, List.of(
        workspace,
        denyRead(RulePath.glob(RulePath.quote(base.resolve("real")
            .toString()) + "/z**"))
    ));

    assertThat(unreachableSegment)
        .contains(DECOY)
        .contains(LIVE)
        .contains(RAN);
  }

  @Test
  void carriesTheRegionDenyWhoseLiteralSitsBelowTheRootsOwnComponent(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path secrets = Files.createDirectories(base.resolve("real/ws/secrets"));
    Files.writeString(secrets.resolve("blob.txt"), DECOY);
    Files.writeString(base.resolve("real/ws/granted.txt"), LIVE);
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Path root = base.resolve("mid/ws");
    String command = "cat " + root.resolve("secrets/blob.txt") + " 2>&1; echo " + SEP + "; cat "
        + root.resolve("granted.txt") + " 2>&1; echo " + SEP + "; echo " + RAN;
    FilesystemRule workspace = FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace");

    String withoutAnyDeny = runRooted(root, command, List.of(workspace));

    assertThat(withoutAnyDeny)
        .contains(DECOY)
        .contains(LIVE)
        .contains(RAN);
    String denied = runRooted(root, command, List.of(
        workspace,
        denyRead(RulePath.glob(RulePath.quote(base.resolve("real")
            .toString()) + "/w**b**"))
    ));

    assertThat(denied)
        .doesNotContain(DECOY)
        .contains(LIVE)
        .contains(RAN);
  }

  @ParameterizedTest
  @ValueSource(strings = {"file", "directory"})
  void refusesTheDeniedRegionWhateverTheHostHeldAtItsPrefix(String shape, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectories(base.resolve(shape + "/real/ws/stash"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(base.resolve(shape + "/real/ws/granted.txt"), LIVE);
    Files.writeString(base.resolve(shape + "/real/ws/spare"), "a name the deny does not reach");
    Path prefix = base.resolve(shape + "/real/ws/sub");
    if ("file".equals(shape)) {
      Files.writeString(prefix, "a regular file the payload removes");
    } else {
      Files.createDirectories(prefix);
    }
    Files.createSymbolicLink(base.resolve(shape + "/mid"), base.resolve(shape + "/real"));
    Path root = base.resolve(shape + "/mid/ws");
    String command = "rm -f " + root.resolve("spare") + " 2>/dev/null; test -e "
        + root.resolve("spare") + " && echo SPARE-HELD || echo SPARE-REMOVED; rm -f "
        + root.resolve("sub") + " 2>/dev/null; mkdir -p " + root.resolve("sub")
        + " 2>/dev/null; cp " + root.resolve("stash/secret.txt") + " "
        + root.resolve("sub/secret.txt") + " 2>/dev/null && echo COPY-OK || echo COPY-REFUSED; cat "
        + root.resolve("sub/secret.txt") + " 2>&1; echo " + SEP + "; cat "
        + root.resolve("granted.txt") + " 2>&1; echo " + SEP + "; echo " + RAN;
    String denied = runRooted(root, command, List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        denyRead(RulePath.tree(prefix))
    ));

    if ("file".equals(shape)) {
      assertThat(denied)
          .contains("COPY-REFUSED");
    } else {
      assertThat(denied)
          .contains("COPY-OK");
    }
    assertThat(denied)
        .contains("SPARE-REMOVED")
        .doesNotContain(DECOY)
        .contains(LIVE)
        .contains(RAN);
  }

  private static FilesystemRule denyRead(RulePath target) {
    return FilesystemRule.deny(target, "credential material", AccessKind.READ);
  }

  private static String readsTheDeniedFileAndTheLiveControlBesideIt(Path root) {
    return "cat " + root.resolve("secrets/secret.txt") + " 2>&1; echo " + SEP + "; cat "
        + root.resolve("granted.txt") + " 2>&1; echo " + SEP + "; echo " + RAN;
  }

  private static String run(Path base, String command, List<FilesystemRule> rules) throws IOException {
    return runRooted(base, command, rules);
  }

  private static String runRooted(Path root, String command, List<FilesystemRule> rules) throws IOException {
    Path logFile = Files.createTempFile("resolved-spelling-", ".log");
    var builder = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(root)
        .logFile(logFile.toFile());
    for (FilesystemRule rule : rules) {
      builder = builder.filesystemRule(rule);
    }
    SandboxLaunchRequest request = builder.build();
    List<String> sessionsBefore = LinuxSessionState.sessionEntries();
    List<String> profilesBefore = LinuxSessionState.wardenProfiles();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    try (SandboxedProcess process = launcher.launch(request)) {
      process.waitFor(LAUNCH_TIMEOUT);
      return Files.readString(logFile);
    } finally {
      Files.deleteIfExists(logFile);
      assertThat(LinuxSessionState.sessionEntries())
          .isSubsetOf(sessionsBefore);
      assertThat(LinuxSessionState.wardenProfiles())
          .isSubsetOf(profilesBefore);
    }
  }
}
