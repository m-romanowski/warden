package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.internal;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.main;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.RulePath;
import java.lang.classfile.constantpool.MemberRefEntry;
import org.junit.jupiter.api.Test;

class AncestorLockTest {

  @Test
  void onlyTheAncestorLockAsksAnyPathForTheDirectoriesItPins() throws Exception {
    assertThat(MacOsTeardownPolicyTest.outerNamesOf(main(), entry -> entry instanceof MemberRefEntry member
        && member.owner()
            .asInternalName()
            .equals(internal(RulePath.class))
        && member.name()
            .equalsString("pinnedAncestorDirectories")))
        .containsExactly("AncestorLock");
  }
}
