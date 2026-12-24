package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.condition.OS;

final class ProfileRefusals {

  static final int NO_ENTRY = 2;
  private static final int NAME_TAKEN = 17;

  private ProfileRefusals() {
  }

  static int errno() {
    return OS.LINUX.isCurrentOs() ? 13 : 1;
  }

  static void refused(DirectCallOutcome outcome) {
    assertThat(outcome)
        .hasFieldOrPropertyWithValue("succeeded", false)
        .hasFieldOrPropertyWithValue("errno", errno());
  }

  static void refused(SoftAssertions softly, DirectCallOutcome outcome) {
    softly.assertThat(outcome)
        .hasFieldOrPropertyWithValue("succeeded", false)
        .hasFieldOrPropertyWithValue("errno", errno());
  }

  static void refusedOrNameTaken(SoftAssertions softly, DirectCallOutcome outcome) {
    softly.assertThat(outcome)
        .hasFieldOrPropertyWithValue("succeeded", false);
    softly.assertThat(outcome)
        .extracting(DirectCallOutcome::errno)
        .isIn(errno(), NAME_TAKEN);
  }

  static void noEntry(SoftAssertions softly, DirectCallOutcome outcome) {
    softly.assertThat(outcome)
        .hasFieldOrPropertyWithValue("succeeded", false)
        .hasFieldOrPropertyWithValue("errno", NO_ENTRY);
  }
}
