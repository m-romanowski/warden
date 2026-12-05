package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class AppArmorSessionProfileNamesTest {

  private static final String SESSION_ID = "0123456789abcdef0123456789abcdef";

  @Test
  void rendersTheStackedLabelInTheOrderTheKernelSortsItInto() {
    AppArmorSessionProfileNames names = new AppArmorSessionProfileNames(SESSION_ID, "zzz-bwrap", "aaa-unpriv", "mmm-session");

    assertThat(names.stackedLabel())
        .isEqualTo("aaa-unpriv//&mmm-session//&zzz-bwrap");
  }

  @Test
  void givesEverySessionThreeNamesNoOtherSessionShares() {
    AppArmorSessionProfileNames first = AppArmorSessionProfileNames.forNewSession();
    AppArmorSessionProfileNames second = AppArmorSessionProfileNames.forNewSession();

    assertThat(first.bwrapProfile())
        .isNotEqualTo(second.bwrapProfile());
    assertThat(first.unprivilegedProfile())
        .isNotEqualTo(second.unprivilegedProfile());
    assertThat(first.sessionProfile())
        .isNotEqualTo(second.sessionProfile());
  }
}
