package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.RulePath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ExactPathSpellingTest {

  @ParameterizedTest
  @CsvSource({"/w/d/, /w/d/", "/w//d, /w/d", "/w/My*Project, /w/My*Project"})
  void spellsTheExactPathAsItsTokensKeepingTheTrailingSeparatorThePathDrops(String written, String spelled) {
    assertThat(ExactPathSpelling.of(RulePath.literal(written)))
        .isEqualTo(spelled);
  }

  @Test
  void refusesPatternThatCarriesWildcard() {
    Throwable refused = catchThrowable(() -> ExactPathSpelling.of(RulePath.glob("/w/*")));

    assertThat(refused)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("/w/* carries a wildcard, so it names more than a path");
  }
}
