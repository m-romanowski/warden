package dev.marcinromanowski.warden.kernelguard;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class AssertionDescriptionRuleRanTest {

  @Test
  void runsInAProjectWhoseTestSourceSetsTheAssertionDescriptionRuleChecksAtCompile() {
    assertThat(System.getProperty("warden.assertionDescriptions")).isEqualTo("checked at compile");
  }
}
