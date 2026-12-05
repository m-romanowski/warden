package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.List;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class GlobPatternTest {

  private static final List<String> SAMPLE_PATHS = List.of(
      "/secret", "/a/secret", "/a/b/secret", "/w/x", "/w/a/x", "/w/a/b/x",
      "/a", "/a/b", "/a/b/c", "/ab/x", "/a/x", "/abc/x", "/ab/c/x");

  @ParameterizedTest
  @ValueSource(strings = {"**/*.{pem,key}", "**/[.]env", "/w/{a,b}/**", "/w/x[0-9].pem"})
  void refusesTheConstructNeitherPolicyLanguageHas(String pattern) {
    assertThatThrownBy(() -> GlobPattern.parse(pattern))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .asInstanceOf(InstanceOfAssertFactories.type(SandboxRuleRejectedException.class))
        .extracting(SandboxRuleRejectedException::targetPattern)
        .isEqualTo(pattern);
  }

  @ParameterizedTest
  @ValueSource(strings = {"**/*.{pem,key}", "**/[.]env", "/w/x\"y", "/w/trailing\\"})
  void refusesThePatternWhereTheCallerWroteItRatherThanAtLaunch(String pattern) {
    assertThatCode(() -> RulePath.glob(pattern))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @Test
  void acceptsTheEscapedSpellingOfTheRefusedConstruct() {
    assertThat(GlobPattern.parse("/w/a\\{b"))
        .containsExactly(
            new GlobLiteral('/'), new GlobLiteral('w'), new GlobLiteral('/'),
            new GlobLiteral('a'), new GlobLiteral('{'), new GlobLiteral('b')
        );
  }

  @Test
  void readsTheSupportedWildcardsAsWildcardsAndEverythingElseAsItself() {
    assertThat(GlobPattern.parse("**/a*b?c"))
        .containsExactly(
            GlobWildcard.ANY_PATH, new GlobLiteral('/'), new GlobLiteral('a'),
            GlobWildcard.ANY_SEGMENT, new GlobLiteral('b'),
            GlobWildcard.SINGLE_CHARACTER, new GlobLiteral('c')
        );
  }

  @Test
  void readsAnEscapedWildcardAsTheCharacterItIs() {
    assertThat(GlobPattern.parse("a\\*b"))
        .containsExactly(new GlobLiteral('a'), new GlobLiteral('*'), new GlobLiteral('b'));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/w/sub/../secret", "/w/./secret", "/w/*/../secret", "/w/..", "/.."})
  void refusesTheSegmentNoFilenameCanBe(String pattern) {
    assertThatCode(() -> RulePath.glob(pattern))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("relative path segment");
  }

  @ParameterizedTest
  @ValueSource(strings = {"/w/...", "/w/..a", "/w/a..", "/w/a.b", "/w/.env"})
  void acceptsTheNameThatMerelyStartsOrEndsWithDots(String pattern) {
    assertThatCode(() -> RulePath.glob(pattern))
        .doesNotThrowAnyException();
  }

  @Test
  void refusesThePatternEndingInAnEscapeWithNothingToEscape() {
    assertThatThrownBy(() -> GlobPattern.parse("/w/trailing\\"))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("backslash");
  }

  @Test
  void leavesNoSpellingOfItsOwnBetweenDerivedTokensAndTheirRenderedPattern() {
    RulePath derived = RulePath.glob("/w/a\\{b*/**")
        .subtreeContainer()
        .orElseThrow();

    assertThat(GlobPattern.parse(derived.pattern()))
        .containsExactlyElementsOf(derived.tokens());
  }

  @ParameterizedTest
  @CsvSource({
      "/***/secret, /**/secret",
      "/****/secret, /**/secret",
      "/*****/secret, /**/secret",
      "/w/****/x, /w/**/x",
      "/a***/x, /a**/x",
      "/****, /**"
  })
  void readsAnyRunOfStarsAsTheOneRecursiveGlobTheLanguageSaysItIs(String written, String canonical) {
    assertThat(pathsCoveredBy(written))
        .isEqualTo(pathsCoveredBy(canonical));
    assertThat(GlobPattern.parse(written))
        .containsExactlyElementsOf(GlobPattern.parse(canonical));
  }

  @Test
  void keepsTwoRecursiveGlobsApartWhenOneSeparatorSitsBetweenThem() {
    assertThat(pathsCoveredBy("/**/**/secret"))
        .isNotEqualTo(pathsCoveredBy("/**/secret"));
    assertThat(GlobPattern.parse("/**/**/secret"))
        .isNotEqualTo(GlobPattern.parse("/**/secret"));
  }

  private static List<String> pathsCoveredBy(String pattern) {
    PathMatcher matcher = FileSystems.getDefault()
        .getPathMatcher("glob:" + pattern);
    return SAMPLE_PATHS.stream()
        .filter(path -> matcher.matches(Path.of(path)))
        .toList();
  }

  @Test
  void readsTheRepeatedSeparatorAsOneWhereTheGlobLanguageMatchesNothing() {
    PathMatcher jdkMatcher = FileSystems.getDefault()
        .getPathMatcher("glob:/a//b");

    assertThat(jdkMatcher.matches(Path.of("/a/b")))
        .isFalse();
    assertThat(RulePath.glob("/a//b").pattern())
        .isEqualTo("/a//b");
    assertThat(GlobPattern.parse("/a//b"))
        .containsExactlyElementsOf(GlobPattern.parse("/a/b"));
    assertThat(GlobPattern.parse("/a/\\/b"))
        .containsExactlyElementsOf(GlobPattern.parse("/a/b"));
  }

  @Test
  void literalAndGlobDisagreeAboutTheWildcardAndAboutNothingElse() {
    RulePath asLiteral = RulePath.literal("/w/My*Project");
    RulePath asEscapedGlob = RulePath.glob("/w/My\\*Project");
    RulePath asWildcardGlob = RulePath.glob("/w/My*Project");

    assertThat(asLiteral.tokens())
        .containsExactlyElementsOf(asEscapedGlob.tokens());
    assertThat(asWildcardGlob.tokens())
        .contains(GlobWildcard.ANY_SEGMENT);
  }
}
