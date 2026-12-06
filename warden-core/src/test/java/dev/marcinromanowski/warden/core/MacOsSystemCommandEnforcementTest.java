package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSystemCommandEnforcementTest {
  @Test
  void theRealProducerOverThePipeCapacityIsRefusedForOutputSize() {
    assertThatThrownBy(() -> MacOsSystemCommand.output(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        "import sys;sys.stdout.write('x'*70000);sys.stdout.flush()")))
        .hasMessageContaining("output exceeded its bound");
  }

  @Test
  void theRealProducerAtTheOutputBoundCompletesWithoutBlockingThePipe() {
    assertThat(MacOsSystemCommand.output(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        "import sys;sys.stdout.write('x'*65536);sys.stdout.flush()")))
        .hasSize(65_536);
  }
}
