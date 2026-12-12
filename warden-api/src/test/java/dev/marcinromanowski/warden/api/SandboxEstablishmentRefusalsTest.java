package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;

class SandboxEstablishmentRefusalsTest {

  @Test
  void heldControlPlanePortKeepsThePortAndItsHolderThroughSerialization() throws IOException, ClassNotFoundException {
    SandboxControlPlanePortHeldException written = new SandboxControlPlanePortHeldException(47123, "the record of session D", 812);

    SandboxControlPlanePortHeldException read = (SandboxControlPlanePortHeldException) Serialized.roundTrip(written);

    assertThat(read)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(read.port())
        .isEqualTo(47123);
    assertThat(read.holder())
        .isEqualTo("the record of session D");
    assertThat(read.holderPid())
        .isEqualTo(OptionalLong.of(812));
    assertThat(read.getMessage())
        .isEqualTo("the control-plane port 47123 is still held by the record of session D (pid 812)");
  }

  @Test
  void heldControlPlanePortWithAnUnknownHolderHasNoPid() {
    SandboxControlPlanePortHeldException unknown = new SandboxControlPlanePortHeldException(47123, "another uid or another program", -1);

    assertThat(unknown.holderPid())
        .isEmpty();
    assertThat(unknown.getMessage())
        .isEqualTo("the control-plane port 47123 is still held by another uid or another program");
  }

  @Test
  void heldControlPlanePortRefusesaHolderPidBelowTheUnknownMarker() {
    assertThatThrownBy(() -> new SandboxControlPlanePortHeldException(47123, "the record of session D", -5))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("holderPid must be a pid, or -1 when the holder's pid is unknown");
  }

  @Test
  void shutdownRefusalKeepsItsMessageThroughSerialization() throws IOException, ClassNotFoundException {
    SandboxShuttingDownException read = (SandboxShuttingDownException) Serialized.roundTrip(
        new SandboxShuttingDownException("the JVM is shutting down"));

    assertThat(read)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(read.getMessage())
        .isEqualTo("the JVM is shutting down");
  }
}
