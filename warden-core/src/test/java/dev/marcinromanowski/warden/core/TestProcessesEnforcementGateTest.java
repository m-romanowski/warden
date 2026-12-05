package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;

@KernelTest
class TestProcessesEnforcementGateTest {

  @Test
  void startsCommandNamingKernelToolThroughTheWrapperInAnEnforcementGate() {
    List<String> sudo = List.of("/nonexistent-warden-test-processes-gate/sudo");

    assertThat(KernelEnvironment.permitsKernelToolStarts())
        .isTrue();
    assertThat(System.getProperty(KernelEnvironment.PROCESS_START_PROPERTY))
        .isNull();
    assertThatThrownBy(() -> TestProcesses.run(sudo))
        .isInstanceOf(IOException.class)
        .hasMessage("Cannot run program \"/nonexistent-warden-test-processes-gate/sudo\": Exec failed, error: 2 (No such file"
            + " or directory) ");
  }
}
