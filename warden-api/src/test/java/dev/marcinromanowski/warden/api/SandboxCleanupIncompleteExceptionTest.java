package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

class SandboxCleanupIncompleteExceptionTest {

  @Test
  void incompleteCleanupKeepsTheSessionAndItsResourcesThroughSerialization() throws IOException, ClassNotFoundException {
    SandboxCleanupIncompleteException written = new SandboxCleanupIncompleteException("0123456789abcdef0123456789abcdef",
        EnumSet.of(SandboxResource.PORT_HOLDS, SandboxResource.PROXY));

    SandboxCleanupIncompleteException read = (SandboxCleanupIncompleteException) Serialized.roundTrip(written);

    assertThat(read.sessionId())
        .isEqualTo("0123456789abcdef0123456789abcdef");
    assertThat(read.resources())
        .containsExactly(SandboxResource.PROXY, SandboxResource.PORT_HOLDS);
    assertThat(read.getMessage())
        .isEqualTo("sandbox session 0123456789abcdef0123456789abcdef ended, and its close could not release [PROXY, PORT_HOLDS]");
  }

  @Test
  void resourcesAreaCopyTheCallerCannotChange() {
    Set<SandboxResource> given = EnumSet.of(SandboxResource.RESERVATION);
    SandboxCleanupIncompleteException incomplete = new SandboxCleanupIncompleteException("s", given);
    given.add(SandboxResource.OWNERSHIP);

    assertThat(incomplete.resources())
        .containsExactly(SandboxResource.RESERVATION);
    assertThatThrownBy(() -> incomplete.resources()
        .add(SandboxResource.SESSION_FILES))
        .isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void noResourceIsRefused() {
    assertThatThrownBy(() -> new SandboxCleanupIncompleteException("s", Set.of()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("resources must name at least one resource");
  }
}
