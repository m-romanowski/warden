package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import org.junit.jupiter.api.Test;

class AppArmorGlobTranslatorTest {

  @Test
  void passesThroughAlreadyAbsoluteGlobSyntaxUnchanged() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.glob("/workspace/**")))
        .isEqualTo("/workspace/**");
  }

  @Test
  void prependsLeadingSlashToRelativeAnywherePattern() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.glob("**/*.pem")))
        .isEqualTo("/**/*.pem");
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void escapesSpacesInsteadOfLettingThemEndTheClause() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.tree("/home/user/my project")))
        .isEqualTo("/home/user/my\\040project/**");
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void escapesTheOtherCharactersThisGrammarGivesMeaningTo() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.tree("/w/a,b/c#d/e{f}g/h[i]j/k!l/m\tn")))
        .isEqualTo("/w/a\\054b/c\\043d/e\\173f\\175g/h\\133i\\135j/k\\041l/m\\011n/**");
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void escapesLineBreaksInsteadOfEndingTheClauseMidPath() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.literal("/w/evil\n/** rwx,")))
        .isEqualTo("/w/evil\\012/\\052\\052\\040rwx\\054");
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void escapesBackslashesInsteadOfLettingAppArmorReadThemAsAnEscape() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.tree("/home/user/work\\space")))
        .isEqualTo("/home/user/work\\134space/**");
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.literal("/home/user/trailing\\")))
        .isEqualTo("/home/user/trailing\\134");
  }

  @Test
  void escapesEachByteOfNonAsciiCharactersSeparately() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.tree("/w/praća")))
        .isEqualTo("/w/pra\\304\\207a/**");
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void keepsTheGlobSyntaxTheCallerWroteLive() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(
        RulePath.glob(RulePath.quote("/w/my project") + "/**/*.p?m")
    ))
        .isEqualTo("/w/my\\040project/**/*.p?m");
  }

  @Test
  void escapesTheWildcardTheCallerAskedToBeReadLiterally() {
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.tree("/w/My*Project")))
        .isEqualTo("/w/My\\052Project/**");
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.glob("/w/My\\*Project/**")))
        .isEqualTo("/w/My\\052Project/**");
    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.glob("/w/My*Project/**")))
        .isEqualTo("/w/My*Project/**");
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void escapesTheRootLevelReadingTheSameWayItEscapesThePatternItCameFrom() {
    RulePath anywhere = RulePath.glob("**/" + RulePath.quote(".env b"));

    assertThat(anywhere.zeroSegmentForms())
        .singleElement()
        .extracting(AppArmorGlobTranslator::toAppArmorPattern)
        .isEqualTo("/.env\\040b");
  }

  @Test
  void neverSeesTheDoubleQuoteBecauseTheOtherPlatformCannotExpressOne() {
    assertThatThrownBy(() -> RulePath.literal("/w/report\".pem"))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("double quote");
  }

  @Test
  void neverSeesTheNulByteBecauseNoPathCanHoldOne() {
    assertThatThrownBy(() -> RulePath.glob("/w/evil\0/**"))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("NUL");
  }
}
