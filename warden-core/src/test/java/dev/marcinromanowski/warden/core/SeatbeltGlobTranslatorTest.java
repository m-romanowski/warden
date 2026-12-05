package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class SeatbeltGlobTranslatorTest {

  @ParameterizedTest
  @CsvSource({
      "'**/.env',/repo/project/.env",
      "'**/.env',/.env",
      "'**/*.pem',/repo/keys/server.pem",
      "'**/id_rsa*',/Users/x/.ssh/id_rsa",
      "'**/id_rsa*',/Users/x/.ssh/id_rsa.pub",
      "/workspace/**,/workspace/src/Main.java",
      "/a/**/b,/a/x/b",
      "/a/**/b,/a/x/y/b",
      "**/report(final).pem,/report(final).pem",
      "'/w/my project/**',/w/my project/src/Main.java",
      "'/w/a,b/**','/w/a,b/x'",
      "'/w/a#b/**',/w/a#b/x",
      "'/w/back\\slash/**',/w/backslash/x"
  })
  void translatesGlobPatternsToRegexMatchingThePathTheyCover(String pattern, String candidate) {
    String regex = SeatbeltGlobTranslator.toRegex(RulePath.glob(pattern));

    assertThat(candidate)
        .matches(regex);
  }

  @ParameterizedTest
  @CsvSource({
      "'**/.env',/repo/project/.env.example",
      "'**/*.pem',/repo/keys/server.pem.bak",
      "/workspace/**,/other/src/Main.java",
      "/a/**/b,/a/b",
      "/a/**/b,/a/bsuffix",
      "**/report(final).pem,/reportXfinalY.pem",
      "'/w/my project/**',/w/myXproject/src/Main.java",
      "'/w/back\\slash/**',/w/back\\slash/x"
  })
  void translatesGlobPatternsToRegexMissingThePathTheyDoNotCover(String pattern, String candidate) {
    String regex = SeatbeltGlobTranslator.toRegex(RulePath.glob(pattern));

    assertThat(candidate)
        .doesNotMatch(regex);
  }

  @ParameterizedTest
  @CsvSource({
      "'/w/e{f}g','/w/e{f}g'",
      "'/w/h[i]j','/w/h[i]j'",
      "'/w/My*Project','/w/My*Project'",
      "'/w/q?r','/w/q?r'",
      "'/w/back\\slash','/w/back\\slash'"
  })
  void readsEveryCharacterOfTheLiteralPathAsItself(String path, String candidate) {
    String regex = SeatbeltGlobTranslator.toRegex(RulePath.literal(path));

    assertThat(candidate)
        .matches(regex);
  }

  @ParameterizedTest
  @CsvSource({
      "'/w/e{f}g',/w/efg",
      "'/w/h[i]j',/w/hij",
      "'/w/My*Project',/w/MyOtherProject",
      "'/w/q?r',/w/qXr",
      "'/w/back\\slash',/w/backslash"
  })
  void readsNoCharacterOfTheLiteralPathAsWildcardOrEscape(String path, String candidate) {
    String regex = SeatbeltGlobTranslator.toRegex(RulePath.literal(path));

    assertThat(candidate)
        .doesNotMatch(regex);
  }

  @Test
  void rejectsDoubleQuoteRatherThanClosingTheSbplStringLiteralEarly() {
    assertThatThrownBy(() -> SeatbeltGlobTranslator.toRegex(RulePath.glob("**/report\".pem")))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @Test
  void escapesBackslashesRatherThanLettingThemCollapse() {
    assertThat(SeatbeltGlobTranslator.toRegex(RulePath.literal("/w/back\\slash")))
        .isEqualTo("^/w/back\\\\slash$");
  }

  @Test
  void refusesNulBytesBecauseNoPathCanHoldOne() {
    assertThatThrownBy(() -> SeatbeltGlobTranslator.toRegex(RulePath.glob("/w/evil\0/**")))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("NUL");
  }
}
