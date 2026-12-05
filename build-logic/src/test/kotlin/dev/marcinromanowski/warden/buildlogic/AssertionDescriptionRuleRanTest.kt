package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class AssertionDescriptionRuleRanTest {

  @Test
  fun `runs in a project whose test source sets the assertion description rule checks at compile`() {
    assertThat(System.getProperty("warden.assertionDescriptions")).isEqualTo("checked at compile")
  }
}
