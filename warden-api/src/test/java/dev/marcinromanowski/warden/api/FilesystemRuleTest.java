package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Set;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class FilesystemRuleTest {

  private static final String DIRECTORY = "/workspace/secrets";

  @ParameterizedTest
  @EnumSource(Decision.class)
  void validatesTheLockDerivationForEveryDecisionThatFoldsIntoDeny(Decision decision) {
    if (!decision.foldsIntoDeny()) {
      return;
    }

    assertThatThrownBy(() -> new FilesystemRule(
        RulePath.glob("/w/**.pem"), Set.of(AccessKind.READ), decision, "credential material"
    ))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "**",
      "**/*",
      "**/*.*",
      "**/.*",
      "**/*a*",
      "**/*.example",
      "/workspace/secrets/**",
      "/workspace/secrets/*",
      "/workspace/secrets/**/*",
      "/workspace/secrets/*.example",
      "/workspace/secrets/?.example",
      "/workspace/secrets/??",
      "/workspace/secrets**",
      "/workspace/**/.env.example"
  })
  void refusesAnExceptionCarryingAnyWildcard(String pattern) {
    assertThatCode(() -> FilesystemRule.exception(RulePath.glob(pattern), "give back", AccessKind.READ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("may not carry a wildcard");
  }

  @Test
  void refusesAnExceptionNamingTheDirectoryRatherThanOneFileInIt() {
    assertThatCode(() -> FilesystemRule.exception(
        RulePath.glob("/workspace/secrets/"), "give back", AccessKind.READ
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("may not carry a wildcard or end in");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/workspace/secrets/.env.example",
      "/workspace/secrets",
      "/workspace/My*Project/.env.example"
  })
  void acceptsAnExceptionNamingOneExactPath(String path) {
    assertThatCode(() -> FilesystemRule.exception(RulePath.literal(path), "give back", AccessKind.READ))
        .doesNotThrowAnyException();
  }

  @Test
  void refusesTheTreeFactoryAsAnExceptionBecauseThatIsWhatItBuilds() {
    assertThatThrownBy(() -> FilesystemRule.exception(RulePath.tree(DIRECTORY), "give back", AccessKind.READ))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @Test
  void namesTheOffendingPatternOnTheRefusalSoCallersCanFindTheRule() {
    RulePath tree = RulePath.glob("/workspace/secrets/**/*");

    assertThatThrownBy(() -> FilesystemRule.exception(tree, "give back", AccessKind.READ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .asInstanceOf(InstanceOfAssertFactories.type(SandboxRuleRejectedException.class))
        .extracting(SandboxRuleRejectedException::targetPattern)
        .isEqualTo("/workspace/secrets/**/*");
  }

  @Test
  void holdsTheSameShapeForEveryAccessKindBecauseWriteAndExecuteOutRankDeniesToo() {
    RulePath tree = RulePath.glob("/workspace/secrets/*");

    assertThatThrownBy(() -> FilesystemRule.exception(tree, "give back", AccessKind.WRITE))
        .isInstanceOf(SandboxRuleRejectedException.class);
    assertThatThrownBy(() -> FilesystemRule.exception(tree, "give back", AccessKind.EXECUTE))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"/workspace/secrets/**", "**/*", "/workspace/secrets/*", "/workspace/secrets/"})
  void leavesTheSameShapeAloneOnAnAllowAndOnTheDeny(String pattern) {
    RulePath tree = RulePath.glob(pattern);

    assertThatCode(() -> FilesystemRule.allow(tree, "grant the tree", AccessKind.READ))
        .doesNotThrowAnyException();
    assertThatCode(() -> FilesystemRule.deny(tree, "refuse the tree", AccessKind.READ))
        .doesNotThrowAnyException();
  }

  @ParameterizedTest
  @ValueSource(strings = {"w/secrets/**", "private/tmp/x", "secrets", "*/x", "?/x", "*"})
  void refusesTheRuleWhoseTargetDoesNotStartAtTheRoot(String pattern) {
    assertThatCode(() -> FilesystemRule.denyRead(RulePath.glob(pattern), "deny"))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("does not start at the filesystem root");
  }

  @ParameterizedTest
  @ValueSource(strings = {"/w/secrets/**", "**/.env", "**", "**/x/*"})
  void acceptsTheRuleWhoseTargetStartsAtTheRootOrSpansEveryDepth(String pattern) {
    assertThatCode(() -> FilesystemRule.denyRead(RulePath.glob(pattern), "deny"))
        .doesNotThrowAnyException();
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/w/**/secret.txt", "/w/**/sub/secret.txt", "/w/a**/secret.txt", "/*/**/secret.txt",
      "**/*/*/.env", "**/??*/secret.txt", "**/??/secret.txt", "**/*/**", "/*/secret.txt"
  })
  void refusesTheDenyEnforceableOnlyByFreezingEveryDirectoryBelowItsPrefix(String pattern) {
    assertThatCode(() -> FilesystemRule.denyRead(RulePath.glob(pattern), "hide credentials"))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("Anchor the deny on the filename instead");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "**/secret.txt", "**/.ssh/id_rsa", "**/*/secret.txt", "/**/*.pem", "/w/secret.txt",
      "/w/sub/secret.txt", "/w/**", "/w/sub/**", "/w/*/secret.txt", "**/*?/secret.txt",
      "**/.ssh/*/id_rsa", "**/a/??/secret.txt", "**.pem", "/**.pem", "**/**.pem"
  })
  void acceptsTheDenyWhoseLocksEachNameTheDirectoriesTheyRefuse(String pattern) {
    assertThatCode(() -> FilesystemRule.denyRead(RulePath.glob(pattern), "hide credentials"))
        .doesNotThrowAnyException();
  }

  @ParameterizedTest
  @EnumSource(AccessKind.class)
  void refusesTheDenyEnforceableOnlyByFreezingEveryDirectoryWhateverKindItNames(AccessKind kind) {
    assertThatCode(() -> FilesystemRule.deny(RulePath.glob("/w/**/secret.txt"), "hide", kind))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("Anchor the deny on the filename instead");
  }

  @ParameterizedTest
  @EnumSource(AccessKind.class)
  void refusesTheDenyMadeOnlyOfWildcardsBecauseOneRenameCarriesThePathPastIt(AccessKind kind) {
    assertThatCode(() -> FilesystemRule.deny(RulePath.glob("/*/*"), "hide", kind))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("\"/*\" keeps its name");
  }

  @Test
  void refusesTheSameShapeAsAnAskRuleToo() {
    assertThatCode(() -> new FilesystemRule(
        RulePath.glob("/w/**/secret.txt"), Set.of(AccessKind.EXECUTE), Decision.ASK, "hide"
    ))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"/w/**.pem", "/w/sub/**.env", "**/w/**.pem", "/?/**.pem", "/*/**.pem"})
  void refusesTheDenyWhoseLastSegmentAbsorbsDirectoriesItDoesNotCover(String pattern) {
    assertThatCode(() -> FilesystemRule.denyRead(RulePath.glob(pattern), "hide credentials"))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("carries a \"**\" with a name after it");
  }

  @Test
  void refusesTheAskRuleTheSameWayAsTheDenyBecauseBothPlatformsCarryItAsOne() {
    RulePath freezing = RulePath.glob("/w/**/secret.txt");

    assertThatCode(() ->
        new FilesystemRule(freezing, Set.of(AccessKind.READ), Decision.ASK, "ask for the credential"))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @Test
  void refusesTheRuleTargetDerivedFromThePatternRatherThanWritten() {
    RulePath derived = RulePath.glob("**/.env")
        .zeroSegmentForms()
        .getFirst();

    assertThatCode(() -> FilesystemRule.denyRead(derived, "deny"))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("does not start at the filesystem root");
  }

  @Test
  void refusesTheExceptionThatOnlyAddressesThePathBecauseThatMeansTwoThings() {
    assertThatCode(() -> FilesystemRule.exception(
        RulePath.literal("/workspace/secret.txt"), "address it", AccessKind.EXTERNAL_DIRECTORY
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("EXTERNAL_DIRECTORY");
  }

  @Test
  void acceptsTheExceptionThatAddressesThePathBesideTheReadBothPlatformsGrant() {
    assertThatCode(() -> FilesystemRule.exception(
        RulePath.literal("/workspace/secret.txt"), "give back",
        AccessKind.EXTERNAL_DIRECTORY, AccessKind.READ
    ))
        .doesNotThrowAnyException();
  }

  @Test
  void refusesTheRuleThatNamesNoAccessKind() {
    assertThatThrownBy(() -> FilesystemRule.allow(RulePath.literal(DIRECTORY), "grant nothing"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("accessKinds");
  }

  @Test
  void acceptsTheSameAccessKindNamedTwiceBecauseThatSaysNothingNew() {
    FilesystemRule rule = FilesystemRule.allow(
        RulePath.literal(DIRECTORY), "grant reads", AccessKind.READ, AccessKind.READ
    );

    assertThat(rule.accessKinds())
        .containsExactly(AccessKind.READ);
  }
}
