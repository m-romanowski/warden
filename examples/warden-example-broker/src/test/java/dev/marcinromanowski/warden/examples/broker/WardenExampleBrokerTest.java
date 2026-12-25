package dev.marcinromanowski.warden.examples.broker;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class WardenExampleBrokerTest {

  @Test
  void payloadReadsTheServicesEventsWithThePlaceholderOnly(@TempDir Path workspace) throws IOException {
    String output = Main.run(workspace.toRealPath());

    assertThat(output)
        .startsWith(": waiting\n")
        .contains("data: event 1\n\n", "data: event 2\n\n", "data: event 3\n\n")
        .doesNotContain("FAKE-DECOY-NOT-REAL");
  }
}
