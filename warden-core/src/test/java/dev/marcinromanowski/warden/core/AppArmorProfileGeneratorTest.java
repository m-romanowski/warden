package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class AppArmorProfileGeneratorTest {

  private static final String PROFILE_NAME = "warden-test-profile";
  private static final String WORKSPACE_ROOT_PATTERN = "/workspace/**";
  private static final String LINK_PROBE_PATH = "/workspace/target";
  private static final String SOMEWHERE_NO_CLAUSE_GRANTS = "/srv/warden-root";

  @Test
  void namesTheGeneratedProfile() {
    String profile = generate(List.of());

    assertThat(profile)
        .contains("profile " + PROFILE_NAME + " ");
  }

  @Test
  void includesTheGenericBootstrapAbstraction() {
    String profile = generate(List.of());

    assertThat(profile)
        .contains("#include <abstractions/base>");
  }

  @Test
  void emitsAllowClauseForAllowedWorkspaceRoot() {
    FilesystemRule workspaceWrite = rule(Set.of(AccessKind.WRITE), RulePath.glob(WORKSPACE_ROOT_PATTERN), Decision.ALLOW);

    String profile = generate(List.of(workspaceWrite));

    assertThat(profile)
        .contains("allow " + WORKSPACE_ROOT_PATTERN + " w,");
  }

  @Test
  void emitsDenyClauseForDeniedCredentialGlob() {
    FilesystemRule denyCredential = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env"), Decision.DENY);

    String profile = generate(List.of(denyCredential));

    assertThat(profile)
        .contains("deny /**/.env r,");
  }

  @Test
  void emitsBothReadAndWriteModeLettersWhenBothAreGranted() {
    FilesystemRule readWrite = rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob(WORKSPACE_ROOT_PATTERN), Decision.ALLOW);

    String profile = generate(List.of(readWrite));

    assertThat(profile)
        .contains("allow " + WORKSPACE_ROOT_PATTERN + " rw,");
  }

  @Test
  void asksFoldToDenyBecauseThereIsNoSynchronousApprovalChannelAtTheSyscallBoundary() {
    FilesystemRule askRule = rule(Set.of(AccessKind.WRITE), RulePath.glob("/workspace/scratch/**"), Decision.ASK);

    String profile = generate(List.of(askRule));

    assertThat(profile)
        .contains("deny /workspace/scratch/** w,")
        .doesNotContain("allow /workspace/scratch/** w,");
  }

  @Test
  void externalDirectoryAloneFoldsIntoReadModeEmission() {
    FilesystemRule externalDirectoryOnly = rule(
        Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.glob("/some/external/root/**"), Decision.ALLOW
    );

    String profile = generate(List.of(externalDirectoryOnly));

    assertThat(profile)
        .contains("allow /some/external/root/** r,");
  }

  @Test
  void bareDirectoryPatternIsEmittedVerbatimForAncestorListingRules() {
    FilesystemRule ancestorListing = rule(Set.of(AccessKind.READ), RulePath.literal("/workspace/parent/"), Decision.ALLOW);

    String profile = generate(List.of(ancestorListing));

    assertThat(profile)
        .contains("allow /workspace/parent/ r,");
  }

  @Test
  void executeEmitsInheritExecSoTheChildStaysUnderTheSameProfile() {
    FilesystemRule executable = rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.literal("/tools/backend"), Decision.ALLOW);

    String profile = generate(List.of(executable));

    assertThat(profile)
        .contains("allow /tools/backend rix,");
  }

  @Test
  void executeOnDenyEmitsBareExecLetterWithNoTransitionQualifier() {
    FilesystemRule unrunnable = rule(Set.of(AccessKind.EXECUTE), RulePath.glob("**/*.sh"), Decision.DENY);

    String profile = generate(List.of(unrunnable));

    assertThat(profile)
        .contains("deny /**/*.sh x,")
        .doesNotContain("deny /**/*.sh ix,");
  }

  @Test
  void readAndExecuteOnDenyKeepsReadAndDropsTheTransitionQualifier() {
    FilesystemRule unreadableAndUnrunnable = rule(
        Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.literal("/tools/backend"), Decision.DENY
    );

    String profile = generate(List.of(unreadableAndUnrunnable));

    assertThat(profile)
        .contains("deny /tools/backend rx,")
        .doesNotContain("deny /tools/backend rix,");
  }

  @Test
  void lockOnDenyEmitsTheSameLockModeLetter() {
    FilesystemRule unlockable = rule(Set.of(AccessKind.READ, AccessKind.LOCK), RulePath.glob("/state/**"), Decision.DENY);

    String profile = generate(List.of(unlockable));

    assertThat(profile)
        .contains("deny /state/** rk,");
  }

  @Test
  void lockEmitsTheDistinctLockModeLetter() {
    FilesystemRule lockable = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.LOCK), RulePath.glob("/state/**"), Decision.ALLOW
    );

    String profile = generate(List.of(lockable));

    assertThat(profile)
        .contains("allow /state/** rwk,");
  }

  @Test
  void writeWithoutLockStillEmitsNoLockModeLetter() {
    FilesystemRule readWrite = rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob("/state/**"), Decision.ALLOW);

    String profile = generate(List.of(readWrite));

    assertThat(profile)
        .contains("allow /state/** rw,")
        .doesNotContain("rwk");
  }

  @Test
  void namesTheDirectoryFormOfAnAllowWithReadAccessOnly() {
    FilesystemRule workspaceRoot = rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal("/workspace"), Decision.ALLOW);

    String profile = generate(List.of(workspaceRoot));

    assertThat(profile)
        .contains("allow /workspace rw,")
        .contains("allow /workspace/ r,")
        .doesNotContain("allow /workspace/ rw,");
  }

  @Test
  void namesNoDirectoryFormForAnAllowThatGrantsNoReadToListWith() {
    FilesystemRule writeOnly = rule(Set.of(AccessKind.WRITE), RulePath.literal("/dev/null"), Decision.ALLOW);

    String profile = generate(List.of(writeOnly));

    assertThat(profile)
        .contains("allow /dev/null w,")
        .doesNotContain("allow /dev/null/ ");
  }

  @Test
  void namesTheDirectoryFormOfDenyClausesTooAndKeepsTheRulesOwnMode() {
    FilesystemRule pluginDirectory = rule(Set.of(AccessKind.WRITE), RulePath.literal("/workspace/.opencode/plugin"), Decision.DENY);

    String profile = generate(List.of(pluginDirectory));

    assertThat(profile)
        .contains("deny /workspace/.opencode/plugin w,")
        .contains("deny /workspace/.opencode/plugin/ w,");
  }

  @Test
  void writeDenyOverSubtreeNamesTheContainerSoNothingIsRenamedOntoIt() {
    FilesystemRule secrets = rule(Set.of(AccessKind.WRITE), RulePath.glob("/workspace/secrets/**"), Decision.DENY);

    String profile = generate(List.of(secrets));

    assertThat(profile)
        .contains("deny /workspace/secrets/** w,")
        .contains("deny /workspace/secrets/ w,");
  }

  @Test
  void readDenyOverSubtreeNamesTheContainerSoTheFilenamesInsideStayHidden() {
    FilesystemRule secrets = rule(Set.of(AccessKind.READ), RulePath.glob("/workspace/secrets/**"), Decision.DENY);

    String profile = generate(List.of(secrets));

    assertThat(profile)
        .contains("deny /workspace/secrets/** r,")
        .contains("deny /workspace/secrets/ r,");
  }

  @Test
  void denyGlobMatchingAnywhereAlsoNamesTheRootLevelFormItsRecursiveGlobMisses() {
    FilesystemRule credentials = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env"), Decision.DENY);

    String profile = generate(List.of(credentials));

    assertThat(profile)
        .contains("deny /**/.env r,")
        .contains("deny /.env r,");
  }

  @Test
  void allowGlobMatchingAnywhereIsLeftWithoutTheRootLevelGrantTheDenyWouldGet() {
    FilesystemRule templates = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env.example"), Decision.ALLOW);

    String profile = generate(List.of(templates));

    assertThat(profile)
        .contains("allow /**/.env.example r,")
        .doesNotContain("allow /.env.example r,");
  }

  @Test
  void grantsWardensOwnReservedFilesWithoutOutrankingAnythingTheCallerWrote() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ), RulePath.glob("/unrelated/**"), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(profile)
        .doesNotContain("priority=")
        .contains("/tmp/warden-session-xyz/target-shell mrix,")
        .contains("/tmp/warden-session-xyz/proxy.sock rw,")
        .contains("/tmp/warden-session-xyz/control.sock rw,")
        .contains(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/bridge-entrypoint.sh r,")
        .contains(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/proxy.sock rw,")
        .doesNotContain("/tmp/warden-session-xyz/**")
        .doesNotContain(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/**")
        .contains("deny /unrelated/** r,");
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void escapesItsOwnReservedPathsAsLiteralsRatherThanAsPatterns() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(),
        Optional.of(new BwrapSessionPaths(Path.of("/var/my sessions/xyz"), false)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(profile)
        .contains("/var/my\\040sessions/xyz/target-shell mrix,")
        .contains("/var/my\\040sessions/xyz/payload-shell mrix,")
        .contains("/var/my\\040sessions/xyz/proxy.sock rw,");
  }

  @Test
  void omitsTheControlSocketClauseWhenTheLaunchHasNoControlPlane() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), false)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(profile)
        .contains("/tmp/warden-session-xyz/proxy.sock rw,")
        .doesNotContain("control.sock");
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void denyThatLinkTurnedToWhatWardenNeedsIsRefusedUnderTheRuleTheCallerWrote(boolean anotherRuleOverTheSamePlace, @TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path needed = Files.createDirectories(base.resolve("needed/session"));
    Path link = Files.createSymbolicLink(base.resolve("cache"), base.resolve("needed"));
    RulePath written = RulePath.tree(link);
    List<FilesystemRule> rules = new ArrayList<>(List.of(rule(Set.of(AccessKind.WRITE), written, Decision.DENY)));
    if (anotherRuleOverTheSamePlace) {
      rules.add(rule(Set.of(AccessKind.READ), RulePath.tree(base.resolve("needed")), Decision.ALLOW));
    }

    assertThatThrownBy(() -> AppArmorProfileGenerator.generate(PROFILE_NAME, rules, Optional.of(new BwrapSessionPaths(needed, true)),
        Optional.empty(), BwrapArgvGenerator.pathsThisBootstrapMountsOver()))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE)
        .hasFieldOrPropertyWithValue("targetPattern", written.pattern())
        .hasMessageContaining("look at the path before changing the rule")
        .cause()
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN);
  }

  @Test
  void denyThatTheCallerWroteOverWhatWardenNeedsStaysTakenByWardenBesideLink(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path needed = Files.createDirectories(base.resolve("needed/session"));
    Path link = Files.createSymbolicLink(base.resolve("cache"), base.resolve("needed"));
    RulePath written = RulePath.tree(base.resolve("needed"));

    assertThatThrownBy(() -> AppArmorProfileGenerator.generate(PROFILE_NAME, List.of(
        rule(Set.of(AccessKind.WRITE), RulePath.tree(link), Decision.DENY),
        rule(Set.of(AccessKind.WRITE), written, Decision.DENY)
    ), Optional.of(new BwrapSessionPaths(needed, true)), Optional.empty(), BwrapArgvGenerator.pathsThisBootstrapMountsOver()))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasFieldOrPropertyWithValue("targetPattern", written.pattern());
  }

  @Test
  void refusesTheCallerDenyThatCoversWhatWardenItselfNeeds() {
    assertThatThrownBy(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ), RulePath.glob("**/tmp/**"), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("**/tmp/**")
        .hasMessageContaining("/tmp/warden-session-xyz/target-shell");
  }

  @ParameterizedTest
  @EnumSource(AccessKind.class)
  void refusesTheCallerDenyOverWhatWardenNeedsWhateverKindItNames(AccessKind kind) {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(kind), RulePath.glob("/tmp/**"), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("/tmp/warden-session-xyz/target-shell");
  }

  @Test
  void carriesTheCallerDenyWhoseLockFreezesWardensOwnDirectoryName() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ), RulePath.glob("/tmp/*/.env"), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(profile)
        .contains("deny /tmp/*/ w,")
        .contains("/tmp/warden-session-xyz/proxy.sock rw,");
  }

  @ParameterizedTest
  @ValueSource(strings = {"/tmp/*/*/.env", "/tmp/*/*/**", "/tmp/*/proxy.sock/**"})
  void carriesTheCallerDenyWhoseDirectoryClauseOnlyLooksLikeOneReservedFile(String pattern) {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ), RulePath.glob(pattern), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .doesNotThrowAnyException();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/dev/null", "/dev/*", "**/null"})
  void carriesTheCallerDenyOverTheBitBucketTheBridgeScriptOpens(String pattern) {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob(pattern), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .doesNotThrowAnyException();
  }

  @ParameterizedTest
  @ValueSource(strings = {"**/sleep", "**/socat", "/tmp/warden-sandbox-bridge/sleep", "/tmp/warden-session-xyz/socat"})
  void carriesTheCallerDenyOverThePlumbingToolsTheBridgeBindsInPlace(String pattern) {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.glob(pattern), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void carriesTheCallerDenyOverTheInstalledSocatAndGrantsItNothing() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.literal("/usr/bin/socat1"), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(profile.lines()
        .filter(line -> line.contains("/usr/bin/socat1"))
        .toList())
        .isNotEmpty()
        .allMatch(line -> line.strip()
            .startsWith("deny "));
  }

  @Test
  void refusesTheCallerDenyOverThePayloadShellItsOwnTransitionRunsThrough() {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(
            Set.of(AccessKind.READ), RulePath.literal("/tmp/warden-session-xyz/payload-shell"), Decision.DENY
        )),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("payload-shell");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/tmp/warden-sandbox-bridge/proxy.sock/secret",
      "/tmp/warden-session-xyz/proxy.sock/secret"
  })
  void refusesTheCallerDenyWhoseLockNamesTheSocketWardenWrites(String target) {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ), RulePath.literal(target), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("proxy.sock");
  }

  @Test
  void stillRefusesTheCallerDenyThatReachesOneFileWardenMustOpen() {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ), RulePath.glob("/tmp/*/proxy.sock"), Decision.DENY)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("proxy.sock");
  }

  @Test
  void grantsThePayloadShellSoTheProfileItTransitionsIntoCanRunIt() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(profile)
        .contains("/tmp/warden-session-xyz/payload-shell mrix,");
  }

  @Test
  void pinsTheAncestorsOfAskRulesAsItDoesForDenies() {
    RulePath key = RulePath.literal("/workspace/vault/key");

    assertThat(generate(List.of(rule(Set.of(AccessKind.READ), key, Decision.ASK))))
        .contains("deny /workspace/vault/ w,")
        .contains("deny /workspace/vault w,");
    assertThat(generate(List.of(rule(Set.of(AccessKind.READ), key, Decision.ALLOW))))
        .doesNotContain("deny /workspace/vault/ w,")
        .doesNotContain("deny /workspace/vault w,");
  }

  @Test
  void grantsNoReadLetterToTheAllowThatNamesExecuteAlone() {
    FilesystemRule executeOnly = rule(Set.of(AccessKind.EXECUTE), RulePath.literal("/tools/backend"), Decision.ALLOW);

    List<String> clauses = generate(List.of(executeOnly))
        .lines()
        .map(String::strip)
        .filter(line -> line.startsWith("allow /tools/backend "))
        .map(line -> upToTheComma(line.substring("allow ".length())))
        .toList();

    assertThat(clauses)
        .isNotEmpty()
        .allSatisfy(clause -> assertThat(modeOf(clause))
            .contains("x")
            .doesNotContain("r"));
  }

  @Test
  void carriesTheReasonOnEveryPinnedDirectoryClause() {
    FilesystemRule deny = rule(
        Set.of(AccessKind.READ), RulePath.literal("/tree/sub/secret.txt"), Decision.DENY
    );

    assertThat(generate(List.of(deny)))
        .contains("deny /tree/ w, # test reason")
        .contains("deny /tree/sub/ w, # test reason");
  }

  @Test
  void attributesThePinSharedByTwoDeniesToTheFirstOfThem() {
    FilesystemRule first = rule(
        Set.of(AccessKind.READ), RulePath.literal("/tree/sub/one.txt"), Decision.DENY, "first reason"
    );
    FilesystemRule second = rule(
        Set.of(AccessKind.READ), RulePath.literal("/tree/sub/two.txt"), Decision.DENY, "second reason"
    );

    assertThat(generate(List.of(first, second)))
        .contains("deny /tree/sub/ w, # first reason")
        .doesNotContain("deny /tree/sub/ w, # second reason");
  }

  @Test
  void refusesTheCallerExceptionOverWhatWardenNeedsBecauseItOutRanksWardensOwnClauses() {
    assertThatCode(() -> AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(
            Set.of(AccessKind.WRITE),
            RulePath.literal("/tmp/warden-session-xyz/target-shell"),
            Decision.ALLOW_EXCEPTION
        )),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("ALLOW_EXCEPTION");
  }

  @Test
  void permitsSignalsWithinThisProfileAndNoWider() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(),
        Optional.empty(),
        Optional.of("a-bwrap//&" + PROFILE_NAME + "//&z-unpriv"),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );

    assertThat(profile)
        .contains("signal peer=" + PROFILE_NAME + ",")
        .contains("signal peer=a-bwrap//&" + PROFILE_NAME + "//&z-unpriv,")
        .doesNotContain("\n  signal,");
  }

  @Test
  void omitsTheStackedSignalSpellingWhenNoStackIsGiven() {
    String profile = AppArmorProfileGenerator.generate(PROFILE_NAME, List.of());

    assertThat(profile)
        .contains("signal peer=" + PROFILE_NAME + ",")
        .doesNotContain("//&");
  }

  @Test
  void externalDirectoryAloneGrantsTraversalWithoutTheListing() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(
            rule(Set.of(AccessKind.EXTERNAL_DIRECTORY), RulePath.literal("/home/someone"), Decision.ALLOW),
            rule(Set.of(AccessKind.READ), RulePath.literal("/home/other"), Decision.ALLOW)
        )
    );

    assertThat(profile)
        .contains("allow /home/someone r,")
        .doesNotContain("allow /home/someone/ r,")
        .contains("allow /home/other/ r,");
  }

  @Test
  void denyGlobNamingEveryDirectoryDoesNotNameTheFilesystemRootItself() {
    FilesystemRule everyDirectory = rule(Set.of(AccessKind.WRITE), RulePath.glob("**/"), Decision.DENY);

    String profile = generate(List.of(everyDirectory));

    assertThat(profile)
        .contains("deny /**/ w,")
        .doesNotContain("deny / w,");
  }

  @Test
  void readTreeListsItsContainerAndGivesTheRecursivePatternNoDirectoryForm() {
    FilesystemRule recursive = rule(Set.of(AccessKind.READ), RulePath.glob("/workspace/**"), Decision.ALLOW);

    String profile = generate(List.of(recursive));

    assertThat(profile)
        .contains("allow /workspace/** r,")
        .contains("allow /workspace/ r,")
        .doesNotContain("allow /workspace/**/ r,");
  }

  @Test
  void leavesPatternsAlreadyInDirectoryFormAlone() {
    FilesystemRule directoryForm = rule(Set.of(AccessKind.READ), RulePath.literal("/workspace/parent/"), Decision.ALLOW);

    String profile = generate(List.of(directoryForm));

    assertThat(profile)
        .contains("allow /workspace/parent/ r,")
        .doesNotContain("allow /workspace/parent// r,");
  }

  @Test
  void denyGlobWithTheRepeatedLeadingRecursiveGlobNamesEveryDepthItMisses() {
    FilesystemRule credentials = rule(Set.of(AccessKind.READ), RulePath.glob("**/**/.env"), Decision.DENY);

    String profile = generate(List.of(credentials));

    assertThat(profile)
        .contains("deny /**/**/.env r,")
        .contains("deny /**/.env r,")
        .contains("deny /.env r,");
  }

  @Test
  void emitsTheDenyAndTheAllowItOverlapsAsClausesOfTheirOwn() {
    FilesystemRule denyCredential = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env"), Decision.DENY);
    FilesystemRule allowWorkspace = rule(Set.of(AccessKind.READ), RulePath.glob(WORKSPACE_ROOT_PATTERN), Decision.ALLOW);

    String profile = generate(List.of(denyCredential, allowWorkspace));

    assertThat(profile)
        .contains("deny /**/.env r,")
        .contains("allow " + WORKSPACE_ROOT_PATTERN + " r,");
  }

  @Test
  void declaredExceptionOutranksTheDenyGlobThatCoversIt() {
    FilesystemRule allowException = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyCredentialGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);

    String profile = generate(List.of(allowException, denyCredentialGlob));

    assertThat(profile)
        .contains("deny /**/.env* r,")
        .doesNotContain("[^")
        .contains("priority=1 allow /workspace/.env.example r,");
  }

  @Test
  void ordinaryAllowDoesNotOutrankTheDenyGlobThatCoversIt() {
    FilesystemRule plainAllow = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW
    );
    FilesystemRule denyCredentialGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);

    String profile = generate(List.of(plainAllow, denyCredentialGlob));

    assertThat(profile)
        .contains("allow /workspace/.env.example r,")
        .doesNotContain("priority=");
  }

  @Test
  void exceptionCarvesOneNamedFileOutOfTheDenyGlob() {
    FilesystemRule exception = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyCredentialGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);

    String profile = generate(List.of(exception, denyCredentialGlob));

    assertThat(profile)
        .contains("priority=1 allow /workspace/.env.example r,")
        .contains("deny /**/.env* r,");
  }

  @Test
  void givesAnExceptionNoTrailingSlashCompanionSoItReachesThePathAndNotItsListing() {
    FilesystemRule denySecrets = rule(Set.of(AccessKind.READ), RulePath.tree("/workspace/secrets"), Decision.DENY);
    FilesystemRule exception = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/secrets/inner"), Decision.ALLOW_EXCEPTION
    );

    String profile = generate(List.of(denySecrets, exception));

    assertThat(profile)
        .contains("priority=1 allow /workspace/secrets/inner r,")
        .doesNotContain("priority=1 allow /workspace/secrets/inner/ r,");
  }

  @Test
  void exceptionNamingOnlyReadLeavesTheWriteDenyBiting() {
    FilesystemRule allowReadOfOneFile = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/cert.pem"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyReadOfTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/*.pem"), Decision.DENY);
    FilesystemRule denyWriteOfTheGlob = rule(Set.of(AccessKind.WRITE), RulePath.glob("**/*.pem"), Decision.DENY);

    String profile = generate(List.of(allowReadOfOneFile, denyReadOfTheGlob, denyWriteOfTheGlob));

    assertThat(profile)
        .contains("priority=1 allow /workspace/cert.pem r,")
        .doesNotContain("priority=1 allow /workspace/cert.pem rw,")
        .contains("deny /**/*.pem w,");
  }

  @Test
  void exceptionNamingMoreKindsThanTheDenyEmitsEveryOneOfThem() {
    FilesystemRule allowReadWrite = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal("/workspace/cert.pem"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyWriteOfTheGlob = rule(Set.of(AccessKind.WRITE), RulePath.glob("**/*.pem"), Decision.DENY);

    String profile = generate(List.of(allowReadWrite, denyWriteOfTheGlob));

    assertThat(profile)
        .contains("priority=1 allow /workspace/cert.pem rw,")
        .contains("deny /**/*.pem w,");
  }

  @Test
  void ordinaryAllowLeavesTheDenyItOverlapsUntouchedInEitherOrder() {
    FilesystemRule denyCredentialGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);
    FilesystemRule ordinaryAllow = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW
    );

    assertThat(generate(List.of(denyCredentialGlob, ordinaryAllow)))
        .contains("deny /**/.env* r,")
        .doesNotContain("priority=");
    assertThat(generate(List.of(ordinaryAllow, denyCredentialGlob)))
        .contains("deny /**/.env* r,")
        .doesNotContain("priority=");
  }

  @Test
  void rejectsReasonContainingLineBreak() {
    FilesystemRule ruleWithNewlineInReason = new FilesystemRule(
        RulePath.glob(WORKSPACE_ROOT_PATTERN),
        Set.of(AccessKind.READ),
        Decision.ALLOW,
        "harmless\nallow /** rwx,"
    );
    List<FilesystemRule> filesystemRules = List.of(ruleWithNewlineInReason);

    assertThatThrownBy(() -> generate(filesystemRules))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  @ParameterizedTest
  @ValueSource(strings = {"harmless { allow", "harmless } allow", "harmless include <abstractions/base>"})
  void rejectsReasonAppArmorWouldReadAsPolicyAsRuleRejection(String reason) {
    List<FilesystemRule> filesystemRules = List.of(new FilesystemRule(
        RulePath.glob(WORKSPACE_ROOT_PATTERN), Set.of(AccessKind.READ), Decision.ALLOW, reason
    ));

    assertThatThrownBy(() -> generate(filesystemRules))
        .isInstanceOfSatisfying(
            SandboxRuleRejectedException.class,
            refusal -> assertThat(refusal.targetPattern())
                .isEqualTo(reason)
        );
  }

  @Test
  void rejectsBlankProfileName() {
    assertThatThrownBy(() -> AppArmorProfileGenerator.generate(" ", List.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void qualifiesOnlyExceptionsAndTheLocksAboveThem() {
    String profile = AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(
            rule(Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW_EXCEPTION),
            rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY),
            rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(Path.of("/workspace")), Decision.ALLOW)
        ),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.empty(),
        keptWithTheWorkspaceRootTheWayEveryLaunchSuppliesIt()
    );

    List<String> qualified = profile.lines()
        .map(String::strip)
        .filter(line -> line.startsWith("priority="))
        .toList();

    assertThat(profile)
        .containsPattern("(?m)^\\s*priority=");
    assertThat(qualified)
        .allSatisfy(line -> assertThat(line)
            .matches("priority=1 allow /workspace/\\.env\\.example r,.*|priority=2 deny /workspace/? w,.*"));
  }

  @Test
  void pinsNothingForTheDenyCarryingOnlyWildcardsAboveTheName() {
    FilesystemRule denyAtEveryDepth = rule(Set.of(AccessKind.READ), RulePath.glob("**/**/.env"), Decision.DENY);

    String profile = generate(List.of(denyAtEveryDepth));

    assertThat(profile.lines().filter(line -> line.contains(" w,")).toList())
        .isEmpty();
  }

  @Test
  void derivesTheSameProfileWhicheverRunOfStarsTheCallerTyped() {
    FilesystemRule written = rule(Set.of(AccessKind.READ), RulePath.glob("/****/secret"), Decision.DENY);
    FilesystemRule canonical = rule(Set.of(AccessKind.READ), RulePath.glob("/**/secret"), Decision.DENY);

    assertThat(generate(List.of(written)))
        .isEqualTo(generate(List.of(canonical)));
  }

  @Test
  void grantsNoLinkPermissionForAnyAccessKindsTheCallerCanName() {
    List<String> modes = everyModeTheGeneratorEmits();

    assertThat(modes)
        .isNotEmpty()
        .allSatisfy(mode -> assertThat(mode)
            .matches("[a-z]+")
        );
    assertThat(modes)
        .noneMatch(mode -> mode.contains("l"));
  }

  @Test
  void refusesNothingInThatSweepBeyondTheExceptionNamingAddressabilityAlone() {
    assertThat(everyRefusalTheGeneratorRaises())
        .allSatisfy(refusal -> assertThat(refusal)
            .startsWith(Decision.ALLOW_EXCEPTION
                + " an ALLOW_EXCEPTION may not name EXTERNAL_DIRECTORY without READ")
        );
  }

  private static List<String> everyModeTheGeneratorEmits() {
    List<String> modes = new ArrayList<>();
    for (Decision decision : Decision.values()) {
      for (Set<AccessKind> kinds : everyNonEmptyAccessKindSet()) {
        try {
          String profile = generate(List.of(rule(kinds, RulePath.literal(LINK_PROBE_PATH), decision)));
          modes.addAll(modeLettersNamingWithoutTheQualifierOrThePath(profile));
        } catch (SandboxRuleRejectedException _) {
          continue;
        }
      }
    }
    return modes;
  }

  private static List<String> everyRefusalTheGeneratorRaises() {
    List<String> refusals = new ArrayList<>();
    for (Decision decision : Decision.values()) {
      for (Set<AccessKind> kinds : everyNonEmptyAccessKindSet()) {
        try {
          generate(List.of(rule(kinds, RulePath.literal(LINK_PROBE_PATH), decision)));
        } catch (SandboxRuleRejectedException e) {
          refusals.add(decision + " " + e.getMessage());
        }
      }
    }
    return refusals;
  }

  private static List<Set<AccessKind>> everyNonEmptyAccessKindSet() {
    AccessKind[] kinds = AccessKind.values();
    List<Set<AccessKind>> sets = new ArrayList<>();
    for (int mask = 1; mask < 1 << kinds.length; mask++) {
      Set<AccessKind> set = EnumSet.noneOf(AccessKind.class);
      for (int index = 0; index < kinds.length; index++) {
        if ((mask & 1 << index) != 0) {
          set.add(kinds[index]);
        }
      }
      sets.add(set);
    }
    return sets;
  }

  private static List<String> modeLettersNamingWithoutTheQualifierOrThePath(String profile) {
    List<String> letters = new ArrayList<>();
    for (String line : profile.split("\\n")) {
      String clause = line.trim();
      if (!clause.contains(LINK_PROBE_PATH)) {
        continue;
      }
      String withoutReason = clause.split("#", 2)[0]
          .trim();
      String[] fields = withoutReason.replace(",", "")
          .split("\\s+");
      letters.add(fields[fields.length - 1]);
    }
    return letters;
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/usr/lib/node_modules", "/usr/lib", "/lib/state", "/lib64/state", "/usr/lib64/state",
      "/bin/tools", "/usr/bin/tools", "/usr/share/app"
  })
  void refusesTheDeclaredMountTheBootstrapWouldGrantOnItsOwn(String destination) {
    assertThatThrownBy(() -> AppArmorProfileGenerator.requireNothingTheBootstrapGrantsIsBoundOverIt(
        Path.of(SOMEWHERE_NO_CLAUSE_GRANTS), Path.of(SOMEWHERE_NO_CLAUSE_GRANTS), List.of(PathMount.readWrite(Path.of(destination)))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("path mount at " + destination);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/usr/lib/warden-root", "/usr/share/warden-root", "/bin", "/lib64/warden-root", "/usr", "/"
  })
  void refusesTheSandboxRootTheBootstrapWouldGrantOnItsOwn(String root) {
    assertThatThrownBy(() -> AppArmorProfileGenerator.requireNothingTheBootstrapGrantsIsBoundOverIt(
        Path.of(root), asThisMachineNamesIt(Path.of(root)), List.of()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("sandbox root at " + root);
  }

  @ParameterizedTest
  @ValueSource(strings = {"/opt/toolchain", "/usr/libfoo/state", "/var/lib/agent", "/srv/data"})
  void carriesTheDeclaredMountNoClauseOfWardensOwnGrants(String destination) {
    assertThatCode(() -> AppArmorProfileGenerator.requireNothingTheBootstrapGrantsIsBoundOverIt(
        Path.of(SOMEWHERE_NO_CLAUSE_GRANTS), Path.of(SOMEWHERE_NO_CLAUSE_GRANTS), List.of(PathMount.readOnly(Path.of(destination)))
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void grantsEveryBootstrapTreeItRefusesMountsUnder() {
    String profile = generate(List.of());

    assertThat(AppArmorProfileGenerator.BOOTSTRAP_GRANTS)
        .isNotEmpty()
        .allSatisfy(grant -> assertThat(profile)
            .contains(grant.pattern() + " " + grant.modes() + ",")
        );
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void refusesMountsUnderEveryBootstrapTreeItGrants(boolean asSession) {
    List<String> granted = treesGrantedWithNoVerbIn(asSession ? sessionProfile() : generate(List.of()));

    assertThat(granted)
        .isNotEmpty();
    assertThat(granted)
        .allSatisfy(tree -> assertThat(AppArmorProfileGenerator.BOOTSTRAP_GRANTS)
            .extracting(BootstrapGrant::tree)
            .contains(tree)
        );
  }

  @ParameterizedTest
  @ValueSource(strings = {"/opt/*/lib", "/opt/lib?", "/opt/[ab]", "/opt/{a,b}", "relative/lib"})
  void refusesTheBootstrapGrantNoPathCanName(String tree) {
    assertThatThrownBy(() -> new BootstrapGrant(tree, "r"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/home/agent/.Private/app-state", "/home/agent/.Private", "/root/.Private/cache",
      "/home/.ecryptfs/agent/.Private/state"
  })
  void refusesTheAllowItsOwnBootstrapDenyWouldSubtractFrom(String granted) {
    FilesystemRule allow = rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(granted), Decision.ALLOW);

    assertThatThrownBy(() -> generate(List.of(allow)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining(".Private");
  }

  @Test
  void refusesTheAllowWhoseOwnClauseIsOneOfThoseDenies() {
    FilesystemRule allow = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob("/home/*/.Private/**"), Decision.ALLOW
    );

    assertThatThrownBy(() -> generate(List.of(allow)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining(".Private");
  }

  @Test
  void refusesTheAllowAskingOnlyForTheOneLetterThatDenyLeaves() {
    FilesystemRule lockOnly = rule(
        Set.of(AccessKind.LOCK), RulePath.literal("/home/agent/.Private/state.db"), Decision.ALLOW
    );

    assertThat(AppArmorProfileGenerator.BOOTSTRAP_DENY_MODE)
        .doesNotContain("k");
    assertThatThrownBy(() -> generate(List.of(lockOnly)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining(".Private");
  }

  @Test
  void carriesTheExceptionOverThatRegionBecauseItOutRanksTheDeny() {
    FilesystemRule exception = rule(
        Set.of(AccessKind.READ), RulePath.literal("/home/agent/.Private/decoy.txt"),
        Decision.ALLOW_EXCEPTION
    );

    assertThatCode(() -> AppArmorProfileGenerator.requireNoAllowWardensOwnDeniesSubtractFrom(
        List.of(exception)
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void carriesTheDenyOverThatRegionBecauseOnlyGrantsAreAsked() {
    FilesystemRule deny = rule(Set.of(AccessKind.READ), RulePath.tree("/home/agent/.Private"), Decision.DENY);

    assertThatCode(() -> AppArmorProfileGenerator.requireNoAllowWardensOwnDeniesSubtractFrom(List.of(deny)))
        .doesNotThrowAnyException();
  }

  @Test
  void emitsEveryDenyInTheListAndNoOtherWithTheLettersItCarries() {
    List<String> emitted = denyClausesIn(generate(List.of()));

    assertThat(emitted)
        .containsExactly(
            "/home/*/.Private/ rwlmx",
            "/home/*/.Private/** rwlmx",
            "/root/.Private/ rwlmx",
            "/root/.Private/** rwlmx",
            "/home/.ecryptfs/*/.Private/ rwlmx",
            "/home/.ecryptfs/*/.Private/** rwlmx"
        );
    assertThat(AppArmorProfileGenerator.BOOTSTRAP_DENY_MODE)
        .contains("r", "w", "l", "m", "x");
  }

  private static List<String> denyClausesIn(String bootstrapText) {
    List<String> clauses = new ArrayList<>();
    for (String line : bootstrapText.lines()
        .toList()) {
      String clause = line.trim()
          .split("#", 2)[0]
          .trim();
      if (!clause.startsWith("deny ") || !clause.endsWith(",")) {
        continue;
      }
      clauses.add(clause.substring("deny ".length(), clause.length() - 1));
    }
    return clauses;
  }

  @ParameterizedTest
  @ValueSource(strings = {"/home/agent", "/home/agent/work", "/root", "/home/agent/.PrivateNotes", "/home"})
  void carriesTheAllowBroadEnoughToCoverThatDenyWithoutNamingIt(String granted) {
    FilesystemRule allow = rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(granted), Decision.ALLOW);

    assertThatCode(() -> generate(List.of(allow)))
        .doesNotThrowAnyException();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/home/*/.Private/x", "/home/**/.Private/**", "**/.Private/**", "/home/agent/.Private*"})
  void carriesTheAllowThatReachesThatRegionOnlyThroughItsOwnWildcard(String granted) {
    FilesystemRule allow = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob(granted), Decision.ALLOW
    );

    assertThatCode(() -> AppArmorProfileGenerator.requireNoAllowWardensOwnDeniesSubtractFrom(
        List.of(allow)
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void coversWithTheListEveryPathItsOwnBootstrapTextGrants() {
    List<Path> granted = everyLiteralPrefixGrantedIn(generate(List.of()));

    assertThat(granted)
        .isNotEmpty();
    assertThat(granted)
        .allSatisfy(path -> assertThat(AppArmorProfileGenerator.BOOTSTRAP_GRANTS)
            .anyMatch(grant -> path.startsWith(grant.treePath()))
        );
  }

  @Test
  void namesTheLettersTheMatchedTreeCarriesInTheRefusal() {
    for (BootstrapGrant grant : AppArmorProfileGenerator.BOOTSTRAP_GRANTS) {
      Path bound = grant.treePath()
          .resolve("warden-probe");

      assertThatThrownBy(() -> refusesTheBindUnderTheGrantedTree(bound))
          .isInstanceOf(SandboxRuleRejectedException.class)
          .hasMessageContaining("grants \"" + grant.modes() + "\"");
    }
  }

  private static void refusesTheBindUnderTheGrantedTree(Path bound) {
    AppArmorProfileGenerator.requireNothingTheBootstrapGrantsIsBoundOverIt(
        Path.of(SOMEWHERE_NO_CLAUSE_GRANTS), Path.of(SOMEWHERE_NO_CLAUSE_GRANTS), List.of(PathMount.readOnly(bound))
    );
  }

  private static List<Path> everyLiteralPrefixGrantedIn(String bootstrapText) {
    List<Path> granted = new ArrayList<>();
    for (String line : bootstrapText.lines()
        .toList()) {
      String clause = line.trim()
          .split("#", 2)[0]
          .trim();
      if (clause.startsWith("deny ") || !clause.endsWith(",") || !clause.contains("/")) {
        continue;
      }
      String pattern = clause.substring(clause.indexOf('/'), clause.lastIndexOf(' '));
      granted.add(Path.of(literalPrefixOf(pattern)));
    }
    return granted;
  }

  private static String literalPrefixOf(String pattern) {
    int firstPatternCharacter = pattern.length();
    for (char character : "*?[{".toCharArray()) {
      int at = pattern.indexOf(character);
      if (at >= 0 && at < firstPatternCharacter) {
        firstPatternCharacter = at;
      }
    }
    String literal = pattern.substring(0, firstPatternCharacter);
    while (literal.length() > 1 && literal.endsWith("/")) {
      literal = literal.substring(0, literal.length() - 1);
    }
    return literal;
  }

  private static List<String> treesGrantedWithNoVerbIn(String profile) {
    List<String> trees = new ArrayList<>();
    for (String line : profile.split("\n")) {
      String clause = withoutLeadingQualifiers(line.trim());
      if (!clause.startsWith("/") || !clause.endsWith(",") || !clause.contains("/** ")) {
        continue;
      }
      trees.add(clause.substring(0, clause.indexOf("/** ")));
    }
    return trees;
  }

  private static String withoutLeadingQualifiers(String clause) {
    String remaining = clause;
    for (String qualifier : List.of("owner ", "audit ", "allow ", "deny ")) {
      if (remaining.startsWith(qualifier)) {
        return qualifier.startsWith("allow") || qualifier.startsWith("deny")
            ? ""
            : withoutLeadingQualifiers(remaining.substring(qualifier.length()));
      }
    }
    if (remaining.startsWith("priority=")) {
      int afterPriority = remaining.indexOf(' ');
      return afterPriority < 0 ? "" : withoutLeadingQualifiers(remaining.substring(afterPriority + 1));
    }
    return remaining;
  }

  private static String sessionProfile() {
    return AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        List.of(rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree("/workspace"), Decision.ALLOW)),
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.of("stacked-label"),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );
  }

  private static Path asThisMachineNamesIt(Path declared) {
    try {
      return declared.toRealPath();
    } catch (java.io.IOException unresolvable) {
      return declared;
    }
  }

  @Test
  void refusesTheExceptionNamingSomethingThisLaunchBindsNothingOver() {
    FilesystemRule outside = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE),
        RulePath.literal("/elsewhere/helper"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule inside = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(inside, denyTheGlob)))
        .contains("priority=1 allow /workspace/.env.example r,");
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(outside, denyTheGlob)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_NOT_IN_THE_SANDBOX)
        .hasMessageContaining("the namespace puts nothing at")
        .hasMessageContaining("/elsewhere/helper");
  }

  @Test
  void refusesTheExceptionNamingSomethingTheNamespaceCreatesEmpty() {
    FilesystemRule onTheEmptyTmpfs = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE),
        RulePath.literal("/tmp/handy-helper"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule insideTheRoot = rule(
        Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(insideTheRoot, denyTheGlob)))
        .contains("priority=1 allow /workspace/.env.example r,");
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(onTheEmptyTmpfs, denyTheGlob)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("the namespace puts nothing at")
        .hasMessageContaining("/tmp/handy-helper");
  }

  @ParameterizedTest(allowZeroInvocations = true)
  @MethodSource("dev.marcinromanowski.warden.core.BootstrapPathsOnThisHost#absent")
  void refusesTheExceptionNamingTheBootstrapPathThisHostDoesNotHave(Path absent) {
    FilesystemRule placeAndRun = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE),
        RulePath.literal(absent), Decision.ALLOW_EXCEPTION
    );
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);

    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(placeAndRun, denyTheGlob)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("the namespace puts nothing at")
        .hasMessageContaining(absent.toString());
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(absent), Decision.ALLOW_EXCEPTION), denyTheGlob
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("the namespace puts nothing at");
  }

  @ParameterizedTest
  @MethodSource("dev.marcinromanowski.warden.core.BootstrapPathsOnThisHost#present")
  void carriesTheExceptionUnderTheBootstrapPathThisHostHas(Path present) {
    Path published = present.resolve("warden-published-sample.txt");
    FilesystemRule overThePresentOne = rule(Set.of(AccessKind.READ), RulePath.literal(published), Decision.ALLOW_EXCEPTION);
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY);

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(overThePresentOne, denyTheGlob)))
        .contains("priority=1 allow " + published + " r,");
  }

  @Test
  void carriesTheExceptionAtTheDeviceNodeTheKernelFills() {
    Path node = Path.of("/dev/zero");
    Path emptied = Path.of("/tmp/zero");
    FilesystemRule denyTheNode = rule(Set.of(AccessKind.READ), RulePath.glob("**/zero"), Decision.DENY);

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(node), Decision.ALLOW_EXCEPTION), denyTheNode
    )))
        .contains("priority=1 allow " + node + " r,");
    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(node), Decision.ALLOW_EXCEPTION),
        denyTheNode
    )))
        .contains("priority=1 allow " + node + " rw,");
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.literal(node), Decision.ALLOW_EXCEPTION),
        denyTheNode
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_NOT_IN_THE_SANDBOX)
        .hasMessageContaining("at that name inside the sandbox is the kernel's");
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(emptied), Decision.ALLOW_EXCEPTION), denyTheNode
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("the namespace puts nothing at");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void carriesTheExceptionAtTheProcfsFileTheKernelFills() {
    Path procfsFile = Path.of("/proc/1/status");
    FilesystemRule denyTheName = rule(Set.of(AccessKind.READ), RulePath.glob("**/status"), Decision.DENY);

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(procfsFile), Decision.ALLOW_EXCEPTION),
        denyTheName
    )))
        .contains("priority=1 allow " + procfsFile + " r,");
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ, AccessKind.EXECUTE), RulePath.literal(procfsFile),
            Decision.ALLOW_EXCEPTION), denyTheName
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("at that name inside the sandbox is the kernel's");
  }

  @Test
  void addsNoPtraceAllowanceOfItsOwnToTheSessionProfile() {
    String body = bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal("/workspace/.env.example"), Decision.ALLOW_EXCEPTION),
        rule(Set.of(AccessKind.READ), RulePath.glob("**/.env*"), Decision.DENY)
    ));

    assertThat(body)
        .contains("priority=1 allow /workspace/.env.example r,")
        .contains("deny /**/.env* r,");
    assertThat(body)
        .doesNotContain("ptrace");
  }

  @Test
  void carriesTheExceptionWhereTheCallersOwnRuleFillsTheName() {
    Path inScratch = Path.of("/tmp/keep.key");
    FilesystemRule scratchWritable = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(Path.of("/tmp")), Decision.ALLOW
    );
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/*.key"), Decision.DENY);
    FilesystemRule carved = rule(Set.of(AccessKind.READ), RulePath.literal(inScratch), Decision.ALLOW_EXCEPTION);

    FilesystemRule elsewhereWritable = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(Path.of("/var/cache")), Decision.ALLOW
    );

    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(elsewhereWritable, denyTheGlob, carved)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_NOT_IN_THE_SANDBOX)
        .hasMessageContaining("no ALLOW of yours names with WRITE");
    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(scratchWritable, denyTheGlob, carved)))
        .contains("priority=1 allow " + inScratch + " r,");
  }

  @Test
  void asksForAnAllowUnderTheEmptyTmpfsAndNotUnderTheMountsTheKernelFills() {
    Path underTheEmptyOne = Path.of("/tmp/scratch");
    Path underTheKernelsOwn = Path.of("/dev/shm/scratch");
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/scratch"), Decision.DENY);
    FilesystemRule scratchWritable = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(Path.of("/tmp")), Decision.ALLOW
    );

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        denyTheGlob, rule(Set.of(AccessKind.READ), RulePath.literal(underTheKernelsOwn), Decision.ALLOW_EXCEPTION)
    )))
        .contains("priority=1 allow " + underTheKernelsOwn + " r,");
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(Path.of("/var/cache")), Decision.ALLOW),
        denyTheGlob, rule(Set.of(AccessKind.READ), RulePath.literal(underTheEmptyOne), Decision.ALLOW_EXCEPTION)
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("no ALLOW of yours names with WRITE");
    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        scratchWritable, denyTheGlob,
        rule(Set.of(AccessKind.READ), RulePath.literal(underTheEmptyOne), Decision.ALLOW_EXCEPTION)
    )))
        .contains("priority=1 allow " + underTheEmptyOne + " r,");
  }

  @Test
  void refusesTheWriteCarryingExceptionThatWouldOnlyFillItsOwnName() {
    Path inScratch = Path.of("/tmp/keep.key");
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/*.key"), Decision.DENY);
    FilesystemRule scratchWritable = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(Path.of("/tmp")), Decision.ALLOW
    );

    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.tree(Path.of("/var/cache")), Decision.ALLOW),
        denyTheGlob,
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(inScratch), Decision.ALLOW_EXCEPTION)
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("no ALLOW of yours names with WRITE");
    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        scratchWritable, denyTheGlob,
        rule(Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.literal(inScratch), Decision.ALLOW_EXCEPTION)
    )))
        .contains("priority=1 allow " + inScratch + " rw,");
  }

  @ParameterizedTest
  @ValueSource(strings = {"/evil-free-name", "/tmp/anything"})
  void refusesTheExceptionNoPatternOfTheCallersActuallyNames(Path unnamed) {
    FilesystemRule anyLogWritable = rule(
        Set.of(AccessKind.READ, AccessKind.WRITE), RulePath.glob("**/*.log"), Decision.ALLOW
    );
    FilesystemRule denyTheGlob = rule(Set.of(AccessKind.READ), RulePath.glob("**/*.secret"), Decision.DENY);

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        anyLogWritable, denyTheGlob,
        rule(Set.of(AccessKind.READ), RulePath.literal(Path.of("/tmp/app.log")), Decision.ALLOW_EXCEPTION)
    )))
        .contains("priority=1 allow /tmp/app.log r,");
    assertThatThrownBy(() -> bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        anyLogWritable, denyTheGlob,
        rule(Set.of(AccessKind.READ), RulePath.literal(unnamed), Decision.ALLOW_EXCEPTION)
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("no ALLOW of yours names with WRITE");
  }

  @ParameterizedTest
  @ValueSource(strings = {"/elsewhere/decoy.txt", "/workspace/decoy.txt"})
  void refusesTheReadOnlyExceptionAboveTheSandboxRoot(Path outside) {
    Path insideTheRoot = Path.of("/workspace/decoy.txt");
    FilesystemRule denyTheName = rule(Set.of(AccessKind.READ), RulePath.glob("**/decoy.txt"), Decision.DENY);

    assertThat(bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(insideTheRoot), Decision.ALLOW_EXCEPTION),
        denyTheName
    )))
        .contains("priority=1 allow " + insideTheRoot + " r,");
    assertThatThrownBy(() -> bodyOfTheSessionWhoseRootIsNestedUnderTheSameFirstComponent(List.of(
        rule(Set.of(AccessKind.READ), RulePath.literal(outside), Decision.ALLOW_EXCEPTION),
        denyTheName
    )))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("the namespace puts nothing at")
        .hasMessageContaining(outside.toString());
  }

  private static String bodyOfTheSessionWhoseRootIsNestedUnderTheSameFirstComponent(List<FilesystemRule> rules) {
    Set<Path> kept = new LinkedHashSet<>(BwrapArgvGenerator.pathsThisBootstrapMountsOver());
    kept.add(Path.of("/workspace/ws"));
    return AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        rules,
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.of("warden-bwrap-xyz//&warden-unpriv-xyz//&warden-sandbox-xyz"),
        Set.copyOf(kept)
    );
  }

  @Test
  void keepsTheExecLettersOutOfEveryExceptionBelowExecute() {
    Map<Set<AccessKind>, List<String>> emitted = exceptionClausesForEveryKindSetBelowExecute();

    assertThat(emitted)
        .isNotEmpty()
        .hasSizeLessThan(15);
    assertThat(exceptionClausesFor(Set.of(AccessKind.READ, AccessKind.EXECUTE)))
        .anySatisfy(clause -> assertThat(modeOf(clause))
            .contains("x"));
    assertThat(emitted)
        .allSatisfy((kinds, clauses) -> assertThat(clauses)
            .isNotEmpty()
            .allSatisfy(clause -> assertThat(modeOf(clause))
                .doesNotContain("m")
                .doesNotContain("x")));
  }

  @Test
  void keepsAnExceptionFromEmittingTheDirectorySpelling() {
    Map<Set<AccessKind>, List<String>> emitted = exceptionClausesForEveryKindSetBelowExecute();

    assertThat(emitted)
        .isNotEmpty();
    assertThat(emitted)
        .allSatisfy((kinds, clauses) -> assertThat(clauses)
            .isNotEmpty()
            .allSatisfy(clause -> assertThat(patternOf(clause))
                .doesNotEndWith("/")));
    assertThatThrownBy(() -> rule(
        Set.of(AccessKind.WRITE), RulePath.literal("/lib64/"), Decision.ALLOW_EXCEPTION
    ))
        .isInstanceOf(SandboxRuleRejectedException.class);
    assertThatThrownBy(() -> rule(
        Set.of(AccessKind.WRITE), RulePath.glob("/lib64/**"), Decision.ALLOW_EXCEPTION
    ))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @Test
  void keepsTheWriteLetterOutOfEveryBootstrapGrant() {
    assertThat(AppArmorProfileGenerator.BOOTSTRAP_GRANTS)
        .isNotEmpty();
    assertThat(AppArmorProfileGenerator.BOOTSTRAP_GRANTS)
        .allSatisfy(grant -> assertThat(grant.modes())
            .doesNotContain("w")
            .doesNotContain("a"));
  }

  private static Map<Set<AccessKind>, List<String>> exceptionClausesForEveryKindSetBelowExecute() {
    Map<Set<AccessKind>, List<String>> emitted = new LinkedHashMap<>();
    for (Set<AccessKind> kinds : everyKindSetBelowExecute()) {
      try {
        emitted.put(kinds, exceptionClausesFor(kinds));
      } catch (SandboxRuleRejectedException refusedAtConstruction) {
        assertThat(kinds)
            .contains(AccessKind.EXTERNAL_DIRECTORY)
            .doesNotContain(AccessKind.READ);
        assertThat(refusedAtConstruction)
            .hasMessageContaining("EXTERNAL_DIRECTORY");
      }
    }
    return emitted;
  }

  private static List<String> exceptionClausesFor(Set<AccessKind> kinds) {
    Path subject = Path.of("/workspace/subject");
    String prefix = "priority=" + 1 + " allow ";
    String body = bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(
        List.of(rule(kinds, RulePath.literal(subject), Decision.ALLOW_EXCEPTION))
    );
    return body.lines()
        .map(String::strip)
        .filter(line -> line.startsWith(prefix))
        .map(line -> line.substring(prefix.length()))
        .map(AppArmorProfileGeneratorTest::upToTheComma)
        .toList();
  }

  private static String patternOf(String clause) {
    return clause.substring(0, clause.lastIndexOf(' '));
  }

  private static String modeOf(String clause) {
    return clause.substring(clause.lastIndexOf(' ') + 1);
  }

  private static Set<Set<AccessKind>> everyKindSetBelowExecute() {
    List<AccessKind> candidates = EnumSet.allOf(AccessKind.class)
        .stream()
        .filter(kind -> kind != AccessKind.EXECUTE)
        .toList();
    Set<Set<AccessKind>> subsets = new LinkedHashSet<>();
    for (int mask = 1; mask < 1 << candidates.size(); mask++) {
      Set<AccessKind> subset = EnumSet.noneOf(AccessKind.class);
      for (int index = 0; index < candidates.size(); index++) {
        if ((mask & 1 << index) != 0) {
          subset.add(candidates.get(index));
        }
      }
      subsets.add(subset);
    }
    return subsets;
  }

  private static String upToTheComma(String clauseTail) {
    return clauseTail.substring(0, clauseTail.indexOf(','));
  }

  @ParameterizedTest
  @MethodSource("everyKindSetOneRuleMayCarryAtOnePathPerFamilyOfWardensOwnDenies")
  void refusesTheExceptionInItsOwnDeniedRegionExactlyWhenItNamesExecute(Set<AccessKind> kinds, String inTheRegion) {
    Optional<FilesystemRule> carved = ruleTheApiAccepts(kinds, inTheRegion, Decision.ALLOW_EXCEPTION);
    if (carved.isEmpty()) {
      return;
    }
    if (kinds.contains(AccessKind.EXECUTE)) {
      assertThatThrownBy(() -> AppArmorProfileGenerator.requireNoAllowWardensOwnDeniesSubtractFrom(
          behindBothKindsOfRuleTheGuardHasToScanPast(carved.orElseThrow())
      ))
          .isInstanceOf(SandboxRuleRejectedException.class)
          .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
          .hasMessageContaining("EXECUTE there runs whatever bytes end up at that name")
          .hasMessageContaining("keep it outside this region and grant it {READ, EXECUTE} with an"
              + " ordinary ALLOW")
          .hasMessageContaining("to a directory the confined process can create");
    } else {
      assertThatCode(() -> AppArmorProfileGenerator.requireNoAllowWardensOwnDeniesSubtractFrom(
          behindBothKindsOfRuleTheGuardHasToScanPast(carved.orElseThrow())
      ))
          .doesNotThrowAnyException();
    }
  }

  @ParameterizedTest
  @MethodSource("everyKindSetOneRuleMayCarryAtOnePathPerFamilyOfWardensOwnDenies")
  void refusesThePlainAllowInItsOwnDeniedRegionWhateverItCarries(Set<AccessKind> kinds, String inTheRegion) {
    Optional<FilesystemRule> granted = ruleTheApiAccepts(kinds, inTheRegion, Decision.ALLOW);
    if (granted.isEmpty()) {
      return;
    }

    assertThatThrownBy(() -> AppArmorProfileGenerator.requireNoAllowWardensOwnDeniesSubtractFrom(
        behindBothKindsOfRuleTheGuardHasToScanPast(granted.orElseThrow())
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN)
        .hasMessageContaining("A deny beats an allow over the same path")
        .hasMessageContaining("Name a path outside it")
        .hasMessageContaining("to a directory the confined process can create");
  }

  @ParameterizedTest
  @MethodSource("everyKindSetOneRuleMayCarryUnderEitherDecisionThatPermits")
  void leavesBothDecisionsAloneOneDirectoryOutsideItsOwnDeniedRegion(Set<AccessKind> kinds, Decision decision) {
    Optional<FilesystemRule> outside =
        ruleTheApiAccepts(kinds, "/home/agent/work/tool.sh", decision);
    if (outside.isEmpty()) {
      return;
    }

    assertThatCode(() -> AppArmorProfileGenerator.requireNoAllowWardensOwnDeniesSubtractFrom(
        List.of(outside.orElseThrow())
    ))
        .doesNotThrowAnyException();
  }

  private static List<FilesystemRule> behindBothKindsOfRuleTheGuardHasToScanPast(FilesystemRule offender) {
    return List.of(
        rule(Set.of(AccessKind.READ), RulePath.glob("**/*.key"), Decision.DENY),
        rule(Set.of(AccessKind.READ), RulePath.literal("/home/agent/.Private/already-there"),
            Decision.ALLOW_EXCEPTION),
        offender
    );
  }

  private static List<String> onePathPerFamilyOfWardensOwnDeniesPlusOneNestedDeeper() {
    return List.of(
        "/home/agent/.Private/tool.sh",
        "/root/.Private/tool.sh",
        "/home/.ecryptfs/agent/.Private/tool.sh",
        "/home/agent/.Private/vendor/bin/tool"
    );
  }

  private static Optional<FilesystemRule> ruleTheApiAccepts(
      Set<AccessKind> kinds,
      String target,
      Decision decision
  ) {
    try {
      return Optional.of(rule(kinds, RulePath.literal(target), decision));
    } catch (SandboxRuleRejectedException refusedAtConstruction) {
      assertThat(kinds)
          .contains(AccessKind.EXTERNAL_DIRECTORY)
          .doesNotContain(AccessKind.READ);
      assertThat(refusedAtConstruction)
          .hasMessageContaining("EXTERNAL_DIRECTORY");
      return Optional.empty();
    }
  }

  private static Stream<Arguments> everyKindSetOneRuleMayCarryAtOnePathPerFamilyOfWardensOwnDenies() {
    return everyKindSetOneRuleMayCarry()
        .flatMap(kinds -> onePathPerFamilyOfWardensOwnDeniesPlusOneNestedDeeper()
            .stream()
            .map(inTheRegion -> Arguments.of(kinds, inTheRegion)));
  }

  private static Stream<Arguments> everyKindSetOneRuleMayCarryUnderEitherDecisionThatPermits() {
    return everyKindSetOneRuleMayCarry()
        .flatMap(kinds -> Stream.of(Decision.ALLOW, Decision.ALLOW_EXCEPTION)
            .map(decision -> Arguments.of(kinds, decision)));
  }

  private static Stream<Set<AccessKind>> everyKindSetOneRuleMayCarry() {
    List<AccessKind> all = List.copyOf(EnumSet.allOf(AccessKind.class));
    List<Set<AccessKind>> sets = new ArrayList<>();
    for (int mask = 1; mask < 1 << all.size(); mask++) {
      Set<AccessKind> kinds = EnumSet.noneOf(AccessKind.class);
      for (int index = 0; index < all.size(); index++) {
        if ((mask & 1 << index) != 0) {
          kinds.add(all.get(index));
        }
      }
      sets.add(Set.copyOf(kinds));
    }
    return sets.stream();
  }

  private static String bodyOfTheSessionCarryingTheStackedLabelEveryLoadSupplies(List<FilesystemRule> rules) {
    return AppArmorProfileGenerator.generate(
        PROFILE_NAME,
        rules,
        Optional.of(new BwrapSessionPaths(Path.of("/tmp/warden-session-xyz"), true)),
        Optional.of("warden-bwrap-xyz//&warden-unpriv-xyz//&warden-sandbox-xyz"),
        keptWithTheWorkspaceRootTheWayEveryLaunchSuppliesIt()
    );
  }

  private static Set<Path> keptWithTheWorkspaceRootTheWayEveryLaunchSuppliesIt() {
    Set<Path> kept = new LinkedHashSet<>(BwrapArgvGenerator.pathsThisBootstrapMountsOver());
    kept.add(Path.of("/workspace"));
    return Set.copyOf(kept);
  }

  private static String generate(List<FilesystemRule> rules) {
    return AppArmorProfileGenerator.generate(PROFILE_NAME, rules);
  }

  private static FilesystemRule rule(Set<AccessKind> kinds, RulePath target, Decision decision) {
    return rule(kinds, target, decision, "test reason");
  }

  private static FilesystemRule rule(
      Set<AccessKind> kinds,
      RulePath target,
      Decision decision,
      String reason
  ) {
    return new FilesystemRule(target, kinds, decision, reason);
  }
}
