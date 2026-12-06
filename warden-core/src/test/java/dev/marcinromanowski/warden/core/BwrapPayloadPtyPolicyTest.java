package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;

class BwrapPayloadPtyPolicyTest {
  @Test
  void theDefaultMasksBothPtmxPathsAfterTheCallersMountsAndBeforeThePayload() {
    List<String> command = List.of("bwrap", "--dev", "/dev", "--", "tool", "--", "argument");
    assertThat(BwrapArgvGenerator.withPayloadPtyPolicy(command, false))
        .containsExactly("bwrap", "--dev", "/dev", "--tmpfs", "/dev/pts", "--ro-bind", "/dev/null",
            "/dev/pts/ptmx", "--", "tool", "--", "argument");
    assertThat(command)
        .containsExactly("bwrap", "--dev", "/dev", "--", "tool", "--", "argument");
  }

  @Test
  void optingInRetainsThePrivateDevptsMount() {
    List<String> command = List.of("bwrap", "--dev", "/dev", "--", "tool");
    assertThat(BwrapArgvGenerator.withPayloadPtyPolicy(command, true))
        .isEqualTo(command);
  }

  @Test
  void malformedCommandCannotMoveMountOptionsIntoPayloadArguments() {
    assertThatThrownBy(() -> BwrapArgvGenerator.withPayloadPtyPolicy(List.of("bwrap", "tool"), false))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("option separator");
  }
}
