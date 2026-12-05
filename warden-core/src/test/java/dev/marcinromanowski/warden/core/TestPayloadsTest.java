package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TestPayloadsTest {

  @Test
  void absentPayloadFailsAndNamesTheCommandThatProvisionsIt(@TempDir Path scratch) {
    Path payloads = scratch.resolve("unprovisioned");
    Optional<String> previous = Optional.ofNullable(System.getProperty(TestPayloads.LOCATION_PROPERTY));
    System.setProperty(TestPayloads.LOCATION_PROPERTY, payloads.toString());
    try {
      assertThatThrownBy(TestPayloads::bun)
          .isInstanceOf(AssertionError.class)
          .hasMessageContaining("executable=" + payloads + "/tools/bun-darwin-aarch64/bun")
          .hasMessageContaining("provisionWith=scripts/provision-macos-test-payloads.sh " + payloads);
    } finally {
      previous.ifPresentOrElse(
          location -> System.setProperty(TestPayloads.LOCATION_PROPERTY, location),
          () -> System.clearProperty(TestPayloads.LOCATION_PROPERTY)
      );
    }
  }
}
