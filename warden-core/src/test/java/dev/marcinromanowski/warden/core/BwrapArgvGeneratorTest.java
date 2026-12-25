package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class BwrapArgvGeneratorTest {

  private static final Path SANDBOX_ROOT = Path.of("/workspace");
  private static final Path SESSION_DIRECTORY = Path.of("/session");
  private static final Path TARGET_BINARY = SESSION_DIRECTORY.resolve("target-shell");
  private static final Path PAYLOAD_SHELL =
      Path.of("/var/lib/warden/sessions/abc/session/payload-shell");
  private static final Path PROFILE_DIRECTORY = Path.of("/home/agent/.config/tool");
  private static final Path CACHE_DIRECTORY = Path.of("/home/agent/.cache/tool");
  private static final BwrapBridgeMount BRIDGE_MOUNT =
      new BwrapBridgeMount(SESSION_DIRECTORY, Path.of("/run/warden-bridge"), List.of());
  private static final List<String> COMMAND = List.of("/bin/sh", "-c", "true");

  @ParameterizedTest
  @ValueSource(strings = {"/tmp", "/dev/shm", "/home/agent", "/var/cache", "/run"})
  void makesExceptionParentsInPrivateFilesystemsBeforeAnyCallerBind(String scratch) {
    List<Path> directories = BwrapArgvGenerator.directoriesToPrepare(asWritten(
        FilesystemRule.exception(RulePath.literal(scratch + "/build/fixtures/.env"), "fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(scratch + "/build/fixtures/other"), "other", AccessKind.WRITE)
    ), SANDBOX_ROOT, List.of());
    List<String> argv = BwrapArgvGenerator.withPreparedDirectories(
        generate(List.of(PathMount.readOnly(Path.of(scratch + "/other/fixtures")))), directories);

    assertThat(argv)
        .containsSubsequence("--tmpfs", "/tmp", "--perms", "0755", "--dir", scratch + "/build",
            "--perms", "0755", "--dir", scratch + "/build/fixtures", "--bind", SANDBOX_ROOT.toString(), "--ro-bind",
            scratch + "/other/fixtures");
    assertThat(Collections.frequency(argv, scratch + "/build/fixtures"))
        .isEqualTo(1);
  }

  @Test
  void preparesNothingInsideCallerContentOrKernelFilesystemsNorForDenies() {
    Path root = Path.of("/dev/shm/root");
    List<AncestorLock> locks = asWritten(
        FilesystemRule.exception(RulePath.literal("/tmp/bound/fixtures/.env"), "bound fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal("/dev/shm/root/fixtures/.env"), "root fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal("/proc/7/.env"), "proc fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal("/dev/other/.env"), "dev fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal("/etc/missing/.env"), "bootstrap fixture", AccessKind.READ),
        FilesystemRule.denyRead(RulePath.literal("/home/agent/private/secret"), "a deny")
    );

    assertThat(BwrapArgvGenerator.directoriesToPrepare(locks, root, List.of(PathMount.readWrite(Path.of("/tmp/bound")))))
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void preparesTheDirectoriesUnderEachNameOfTheLinkedRootThatNoBindCovers(boolean writtenUnderTheResolvedName, @TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path resolved = Files.createDirectories(base.resolve("data/ws"));
    Path root = Files.createSymbolicLink(base.resolve("ws"), resolved);
    Path written = writtenUnderTheResolvedName ? resolved : root;
    List<AncestorLock> locks = AncestorLock.of(ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(List.of(
        FilesystemRule.exception(RulePath.literal(written.resolve("cfg/keep.key")), "fixture", AccessKind.READ)), Set.of(root)));

    assertThat(BwrapArgvGenerator.directoriesToPrepare(locks, root, List.of()))
        .contains(base, resolved.getParent(), resolved, resolved.resolve("cfg"))
        .doesNotContain(root, root.resolve("cfg"));
  }

  @Test
  void leavesTheArgumentsAsTheyAreWithoutAnyDirectoryToPrepare() {
    List<String> argv = generate(List.of());

    assertThat(BwrapArgvGenerator.withPreparedDirectories(argv, List.of()))
        .isEqualTo(argv);
  }

  private static List<AncestorLock> asWritten(FilesystemRule... rules) {
    return AncestorLock.of(new SpellingExpansion(List.of(rules), Map.of(), Map.of()));
  }

  @Test
  void emitsNoDeclaredMountArgumentsWhenNoneAreDeclared() {
    List<String> argv = generate(List.of());

    assertThat(argv)
        .filteredOn("--ro-bind"::equals)
        .hasSize(3);
    assertThat(argv)
        .filteredOn("--bind"::equals)
        .hasSize(1);
  }

  @Test
  void bindsThePayloadShellAtItsOwnPathBecauseTheTransitionIsKeyedOnThatPath() {
    List<String> argv = generate(List.of());

    assertThat(argv)
        .containsSequence("--ro-bind", PAYLOAD_SHELL.toString(), PAYLOAD_SHELL.toString());
    assertThat(argv.indexOf(PAYLOAD_SHELL.toString()))
        .isGreaterThan(rootTmpfsIndex(argv));
  }

  @Test
  void bindsTheSessionDirectoryReadOnlySoNothingInsideCanReplaceWhatWardenPutThere() {
    List<String> argv = generate(List.of());

    assertThat(argv)
        .containsSequence(
            "--ro-bind",
            SESSION_DIRECTORY.toString(),
            "/run/warden-bridge"
        );
  }

  @Test
  void emitsReadOnlyMountsAsRoBindAtTheIdenticalSourceAndDestination() {
    List<String> argv = generate(List.of(PathMount.readOnly(PROFILE_DIRECTORY)));

    assertThat(argv)
        .containsSequence("--ro-bind", PROFILE_DIRECTORY.toString(), PROFILE_DIRECTORY.toString());
  }

  @Test
  void emitsReadWriteMountsAsBindAtTheIdenticalSourceAndDestination() {
    List<String> argv = generate(List.of(PathMount.readWrite(CACHE_DIRECTORY)));

    assertThat(argv)
        .containsSequence("--bind", CACHE_DIRECTORY.toString(), CACHE_DIRECTORY.toString());
  }

  @Test
  void emitsDeclaredMountsAfterTheSandboxRootBindAndBeforeTheTargetBinaryBind() {
    List<String> argv = generate(List.of(PathMount.readWrite(CACHE_DIRECTORY)));

    assertThat(argv)
        .containsSubsequence(
            SANDBOX_ROOT.toString(),
            CACHE_DIRECTORY.toString(),
            TARGET_BINARY.toString()
        );
  }

  @Test
  void emitsDeclaredMountsInDeclarationOrder() {
    List<PathMount> mounts = List.of(
        PathMount.readOnly(PROFILE_DIRECTORY),
        PathMount.readWrite(CACHE_DIRECTORY)
    );

    List<String> argv = generate(mounts);

    assertThat(argv)
        .containsSubsequence(
            "--ro-bind",
            PROFILE_DIRECTORY.toString(),
            "--bind",
            CACHE_DIRECTORY.toString()
        );
  }

  @Test
  void keepsTheCommandLastBehindTheArgumentSeparator() {
    List<String> argv = generate(List.of(PathMount.readOnly(PROFILE_DIRECTORY)));

    assertThat(argv.subList(argv.indexOf("--") + 1, argv.size()))
        .isEqualTo(COMMAND);
  }

  @Test
  void refusesMountsThatWouldReplaceThePrivateTemporaryFilesystem() {
    assertThatThrownBy(() -> generate(List.of(PathMount.readWrite(Path.of("/tmp")))))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("/tmp");
  }

  @Test
  void refusesMountsThatWouldReplaceTheReadOnlyBootstrap() {
    assertThatThrownBy(() -> generate(List.of(PathMount.readWrite(Path.of("/etc")))))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("/etc");
  }

  @Test
  void refusesMountsSittingAboveReservedPaths() {
    assertThatThrownBy(() -> generate(List.of(PathMount.readOnly(Path.of("/usr")))))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("/usr");
  }

  @Test
  void unsharesTheNetworkNamespaceThatLeavesTheProxyBridgeTheOnlyRouteOut() {
    assertThat(generate(List.of()))
        .contains("--unshare-net");
  }

  @Test
  void unsharesThePidNamespaceThatBoundsEachSessionsProcessesToIt() {
    assertThat(generate(List.of()))
        .contains("--unshare-pid");
  }

  @Test
  void unsharesTheIpcNamespaceThatKeepsEachSessionsOwnIpcObjectsToIt() {
    assertThat(generate(List.of()))
        .contains("--unshare-ipc");
  }

  @Test
  void leavesThePayloadOutOfTheInitRoleThatPidNamespaceCreates() {
    assertThat(generate(List.of()))
        .doesNotContain("--as-pid-1");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/var/lib/warden/sessions",
      "/var/lib/warden",
      "/var/lib/warden/sessions/someone-elses-session",
      "/var"
  })
  void refusesMountThatWouldExposeTheSessionStore(String mountPath) {
    PathMount mount = PathMount.readWrite(Path.of(mountPath));

    assertThatThrownBy(() -> generate(List.of(mount)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("/var/lib/warden/sessions");
  }

  private static int rootTmpfsIndex(List<String> argv) {
    assertThat(argv)
        .containsSequence("--tmpfs", "/");
    return Collections.indexOfSubList(argv, List.of("--tmpfs", "/"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/", "/proc", "/dev", "/tmp", "/etc", "/var/lib/warden/sessions"})
  void refusesTheSandboxRootThatWouldShadowItsOwnSetup(String root) {
    assertThatThrownBy(() -> BwrapArgvGenerator.generate(
        Path.of(root), asThisMachineNamesItBecauseNoOtherPairIsAccepted(Path.of(root)), List.of(), TARGET_BINARY, PAYLOAD_SHELL,
        BRIDGE_MOUNT, COMMAND
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("sandbox root " + root);
  }

  @Test
  void refusesTheSandboxRootWhoseNameNowResolvesSomewhereOtherThanWhereItWasResolved(@TempDir Path tempDirParameter)
      throws IOException {
    Path root = Files.createDirectory(tempDirParameter.toRealPath()
        .resolve("root"));
    Path elsewhere = Files.createDirectory(tempDirParameter.toRealPath()
        .resolve("elsewhere"));

    assertThatThrownBy(() -> BwrapArgvGenerator.generate(
        root, elsewhere, List.of(), TARGET_BINARY, PAYLOAD_SHELL, BRIDGE_MOUNT, COMMAND
    ))
        .isInstanceOfSatisfying(
            SandboxRuleRejectedException.class,
            refusal -> assertThat(refusal.targetPattern())
                .isEqualTo(root.toString())
        )
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE)
        .hasMessageContaining("now names " + root);
  }

  @Test
  void refusesTheSandboxRootAtEveryNameOneOfItsOwnReservedPathsResolvesTo() {
    List<Path> resolvedElsewhere = BwrapArgvGenerator.reservedPathsResolvedElsewhere();

    assertThat(resolvedElsewhere)
        .isNotEmpty();
    assertThat(resolvedElsewhere)
        .allSatisfy(resolved -> assertThatThrownBy(() -> generateRootedAt(resolved))
            .isInstanceOf(SandboxRuleRejectedException.class)
            .hasMessageContaining("sandbox root " + resolved)
        );
  }

  @ParameterizedTest
  @ValueSource(strings = {"/", "/proc", "/dev", "/tmp", "/var/lib/warden/sessions"})
  void refusesTheDeclaredMountThatWouldShadowItsOwnSetup(String mount) {
    assertThatThrownBy(() -> generate(List.of(PathMount.readOnly(Path.of(mount)))))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("path mount " + mount);
  }

  @Test
  void carriesTheSandboxRootAndMountThatShadowNothing() {
    List<String> argv = BwrapArgvGenerator.generate(
        SANDBOX_ROOT, SANDBOX_ROOT, List.of(PathMount.readOnly(PROFILE_DIRECTORY)), TARGET_BINARY,
        PAYLOAD_SHELL, BRIDGE_MOUNT, COMMAND
    );

    assertThat(argv)
        .contains(SANDBOX_ROOT.toString(), PROFILE_DIRECTORY.toString());
  }

  @Test
  void bindsTheSandboxRootAtTheNameResolvedOnceAndKeepsTheCallersSpellingAsTheDestination() {
    Path resolved = Path.of("/resolved/workspace");

    List<String> argv = BwrapArgvGenerator.generate(
        SANDBOX_ROOT, resolved, List.of(), TARGET_BINARY, PAYLOAD_SHELL, BRIDGE_MOUNT, COMMAND
    );
    int at = argv.indexOf(resolved.toString());

    assertThat(at)
        .isGreaterThan(0);
    assertThat(argv.get(at - 1))
        .isEqualTo("--bind");
    assertThat(argv.get(at + 1))
        .isEqualTo(SANDBOX_ROOT.toString());
  }

  private static List<String> generateRootedAt(Path root) {
    return BwrapArgvGenerator.generate(
        root, asThisMachineNamesItBecauseNoOtherPairIsAccepted(root), List.of(), TARGET_BINARY, PAYLOAD_SHELL, BRIDGE_MOUNT, COMMAND
    );
  }

  private static Path asThisMachineNamesItBecauseNoOtherPairIsAccepted(Path declared) {
    try {
      return declared.toRealPath();
    } catch (IOException unresolvable) {
      return declared;
    }
  }

  private static List<String> generate(List<PathMount> pathMounts) {
    return BwrapArgvGenerator.generate(
        SANDBOX_ROOT, SANDBOX_ROOT, pathMounts, TARGET_BINARY, PAYLOAD_SHELL, BRIDGE_MOUNT, COMMAND
    );
  }
}
