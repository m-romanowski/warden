package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class RulePathTest {

  @ParameterizedTest
  @CsvSource({"/w/d/, /w/d", "/w//d, /w/d", "/w/My*Project, /w/My*Project"})
  void namesTheExactPathWithItsEscapesResolvedAndWithoutItsTrailingSeparator(String written, String named) {
    assertThat(RulePath.literal(written)
        .onlyPathNamed())
        .hasToString(named);
  }

  @Test
  void namesTheDirectoryWhoseContentsTheSubtreePatternCovers() {
    assertThat(RulePath.glob("/workspace/secrets/**").subtreeContainer())
        .map(RulePath::pattern)
        .contains("/workspace/secrets");
  }

  @Test
  void namesTheSameDirectoryWhicheverFactoryBuiltTheSubtreePattern() {
    RulePath spelledOut = RulePath.literal("/workspace/secrets");

    assertThat(RulePath.tree("/workspace/secrets").subtreeContainer())
        .map(RulePath::pattern)
        .contains(spelledOut.pattern());
  }

  @Test
  void keepsTheEscapesOfTheDirectoryItNamesSoTheContainerIsStillOnePath() {
    RulePath awkward = RulePath.tree("/workspace/My*Project");
    RulePath spelledOut = RulePath.literal("/workspace/My*Project");

    assertThat(awkward.subtreeContainer())
        .map(RulePath::tokens)
        .contains(spelledOut.tokens());
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/workspace/secrets",
      "/workspace/**/.env",
      "/workspace/secrets/*",
      "**",
      "/**",
      "/workspace/secrets**"
  })
  void namesNoContainerForThePatternThatCoversNoDirectorysContents(String pattern) {
    assertThat(RulePath.glob(pattern).subtreeContainer())
        .isEmpty();
  }

  @Test
  void pinsTheLiteralDirectorySittingBelowTheWildcardSegment() {
    assertThat(RulePath.glob("/w/*/sub/secret.txt").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/*", "/w/*/sub");
  }

  @Test
  void pinsTheSegmentSpelledWithTheSingleCharacterWildcard() {
    assertThat(RulePath.glob("/w/???/secret.txt").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/???");
  }

  @Test
  void pinsTheSingleSegmentWildcardBecauseItStaysInOneSegment() {
    assertThat(RulePath.glob("/w/*/x/secret.txt").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/*", "/w/*/x");
  }

  @Test
  void pinsBothDirectoriesWhenTwoDepthsShareOneName() {
    assertThat(RulePath.literal("/w/a/a/secret.txt").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/a", "/w/a/a");
  }

  @Test
  void pinsEveryDirectoryUnderThePrefixTheMiddleRecursiveGlobSpans() {
    assertThat(RulePath.glob("/w/sub/**/secret.txt").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/sub", "/w/sub/**");
  }

  @Test
  void pinsNothingForTheRecursiveGlobWithNoPrefixToLeave() {
    assertThat(RulePath.glob("**/.env").pinnedAncestorDirectories())
        .isEmpty();
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "/w/sub/secret.txt            | /w, /w/sub",
      "/w/sub/**                    | /w, /w/sub",
      "/w/*/secret.txt              | /w, /w/*",
      "/w/???/secret.txt            | /w, /w/???",
      "/w/*x/secret.txt             | /w, /w/*x",
      "/w/sub/**/secret.txt         | /w, /w/sub, /w/sub/**",
      "/w/**/sub/secret.txt         | /w, /w/**, /w/**/sub",
      "**/sub/secret.txt            | **/sub, sub",
      "**/.ssh/id_rsa               | **/.ssh, .ssh",
      "**/a/b/secret.txt            | **/a, **/a/b, a, a/b",
      "**/.env                      | ",
      "**/*?/secret.txt             | ",
      "**/??*/secret.txt            | **/??*, ??*",
      "**/?/secret.txt              | **/?, ?",
      "**/**/.env                   | ",
      "**/**/sub/secret.txt         | **/**/sub, **/sub, sub",
      "/****/secret.txt             | ",
      "/w/**/**/x                   | /w, /w/**, /w/**/**",
      "**                           | ",
      "/secret.txt                  | ",
      "/w/**                        | /w",
      "/*/*                         | /*",
      "*/*                          | *",
      "/*?/*                        | /*?"
  })
  void pinsEverySegmentTheRenameCouldCarryThePathOutOf(String pattern, String expected) {
    List<String> wanted = expected == null || expected.isBlank()
        ? List.of()
        : java.util.Arrays.stream(expected.split(","))
            .map(String::trim)
            .toList();

    assertThat(RulePath.glob(pattern.trim()).pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactlyElementsOf(wanted);
  }

  @Test
  void namesEveryDirectoryAboveItWhoseNameThePatternPins() {
    assertThat(RulePath.literal("/w/sub/secret.txt").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/sub");
  }

  @Test
  void keepsPinningBelowTheSegmentThePatternLeavesWildcard() {
    assertThat(RulePath.glob("/w/*/deeper/secret.txt").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/*", "/w/*/deeper");
  }

  @ParameterizedTest
  @ValueSource(strings = {"**/.env", "**", "/secret.txt"})
  void pinsNoDirectoryForThePatternAnchoredOnTheNameAlone(String pattern) {
    assertThat(RulePath.glob(pattern).pinnedAncestorDirectories())
        .isEmpty();
  }

  @Test
  void pinsTheDirectoryWhoseContentsTheSubtreePatternCovers() {
    assertThat(RulePath.tree("/w/secrets").pinnedAncestorDirectories())
        .map(RulePath::pattern)
        .containsExactly("/w", "/w/secrets");
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "**/.env        | /.env    | true",
      "/**/.env       | /.env    | false",
      "/w/**/.env     | /w/.env  | false",
      "/w/**/.env     | /w/x/.env | true"
  })
  void followsTheGlobLanguageAboutWhatTheRecursiveGlobCovers(
      String pattern,
      String path,
      boolean covered
  ) {
    PathMatcher oracle = FileSystems.getDefault()
        .getPathMatcher("glob:" + pattern.trim());

    assertThat(oracle.matches(Path.of(path.trim())))
        .isEqualTo(covered);
    List<String> readings = RulePath.glob(pattern.trim())
        .zeroSegmentForms()
        .stream()
        .map(RulePath::pattern)
        .toList();

    assertThat(readings)
        .allSatisfy(reading -> assertThat(reading)
            .doesNotContain("**"));
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "**/.env              | .env",
      "**/**/.env           | **/.env, .env",
      "/**/.env             | /.env",
      "/**/**/.env          | /**/.env, /.env",
      "/workspace/**/.env   | ",
      "**/                  | "
  })
  void namesEveryShallowerReadingTheRecursiveGlobItselfMisses(String pattern, String expected) {
    List<String> wanted = expected == null || expected.isBlank()
        ? List.of()
        : java.util.Arrays.stream(expected.split(","))
            .map(String::trim)
            .toList();

    assertThat(RulePath.glob(pattern.trim()).zeroSegmentForms())
        .map(RulePath::pattern)
        .containsExactlyElementsOf(wanted);
  }

  @ParameterizedTest
  @ValueSource(strings = {"/**/.env", "/**/**/.env"})
  void namesTheShallowerReadingBehindOneSeparatorTooBecauseTheClauseIsTheSameEitherWay(String pattern) {
    PathMatcher matcher = FileSystems.getDefault()
        .getPathMatcher("glob:" + pattern);

    assertThat(matcher.matches(Path.of("/.env")))
        .isFalse();
    assertThat(RulePath.glob(pattern).zeroSegmentForms())
        .isNotEmpty();
  }

  @Test
  void quotesTheCallersOwnSpellingBackSoRefusalsNameSomethingSearchable() {
    assertThat(RulePath.glob("/w/a\\b").pattern())
        .isEqualTo("/w/a\\b");
  }

  @Test
  void rendersDerivedPatternsFromTheirTokensBecauseNoCallerEverSpelledThem() {
    assertThat(RulePath.glob("/w/My\\*Project/**").subtreeContainer())
        .map(RulePath::pattern)
        .contains("/w/My\\*Project");
  }

  @Test
  void countsTwoSpellingsOfOnePathAsOnePath() {
    assertThat(RulePath.glob("/w/a\\b"))
        .isEqualTo(RulePath.glob("/w/ab"))
        .hasSameHashCodeAs(RulePath.glob("/w/ab"));
  }

  @Test
  void readsRepeatedSeparatorsAsTheOneSeparatorTheyName() {
    assertThat(RulePath.glob("/a//**").subtreeContainer())
        .map(RulePath::pattern)
        .contains("/a");
  }

  @ParameterizedTest
  @CsvSource({
      "/home/agent/.ssh,         /home/agent/.ssh",
      "/home/agent/.ssh/,        /home/agent/.ssh",
      "/home,                    /home",
      "/x,                       /x",
      "/home/*/.ssh/**,          /home",
      "/home/agent/.ssh*,        /home/agent",
      "/home/agent/.ss?/key,     /home/agent",
      "/a/**/b/c,                /a",
      "**,                       /",
      "**/.env,                  /",
      "/**/x,                    /"
  })
  void readsTheLongestPrefixEveryPatternShapeSpellsForItself(String pattern, String expected) {
    assertThat(RulePath.glob(pattern)
        .pathPrefixSpelledLiterally())
        .isEqualTo(Path.of(expected));
  }

  @Test
  void readsTheEscapedWildcardAsTheCharacterItNames() {
    assertThat(RulePath.literal("/home/agent/*literal")
        .pathPrefixSpelledLiterally())
        .isEqualTo(Path.of("/home/agent/*literal"));
  }

  @Test
  void readsThePrefixEveryPathItMatchesStartsWith() {
    RulePath target = RulePath.glob("/home/*/.ssh/**");
    Path prefix = target.pathPrefixSpelledLiterally();

    assertThat(Path.of("/home/agent/.ssh/id_rsa"))
        .startsWithRaw(prefix);
    assertThat(prefix)
        .isEqualTo(Path.of("/home"));
  }
}
