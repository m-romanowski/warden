package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class CharacterDeviceCeilingEnforcementTest {
  @TempDir
  Path temporary;

  @ParameterizedTest
  @CsvSource({
      "NONE,false,ALLOW", "INHERIT,false,ALLOW", "EMBEDDED,false,ALLOW", "NONE,false,ALLOW_EXCEPTION",
      "INHERIT,false,ALLOW_EXCEPTION", "EMBEDDED,false,ALLOW_EXCEPTION"
  })
  void theMandatoryDeviceCeilingAlsoRestrictsAnExplicitDeviceWriteGrant(
      String mode,
      boolean ownPty,
      String decision
  ) throws Exception {
    PayloadPtyTestSupport.prepare(temporary);
    Files.writeString(temporary.resolve("device-rule"), decision + " WRITE");
    List<String> payload = List.of("/bin/sh", "-c", "printf x > /dev/zero && printf DEVICE_WRITE_OK");
    SandboxExecResult positive = TestProcesses.run(payload);
    assertThat(positive.exitCode())
        .isZero();
    assertThat(positive.output())
        .contains("DEVICE_WRITE_OK");
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.launch(temporary, mode, ownPty,
        "pty-check", payload));
    String output = PayloadPtyTestSupport.output(temporary, result);
    PayloadPtyTestSupport.closed(temporary, result, output);
    assertThat(Files.readString(temporary.resolve("status")))
        .isNotIn("Optional[0]", "Optional.empty");
    assertThat(output)
        .contains("Operation not permitted")
        .doesNotContain("DEVICE_WRITE_OK");
    PayloadPtyTestSupport.modes(temporary, mode);
  }

  @ParameterizedTest
  @CsvSource({
      "NONE,false", "INHERIT,false", "EMBEDDED,false"
  })
  void bootstrapDeviceRestorationDoesNotUndoTheCallersExplicitReadDeny(String mode, boolean ownPty) throws Exception {
    PayloadPtyTestSupport.prepare(temporary);
    Files.writeString(temporary.resolve("device-rule"), "DENY READ");
    List<String> payload = List.of("/bin/sh", "-c", "head -c 1 /dev/zero > /dev/null && printf DEVICE_READ_OK");
    SandboxExecResult positive = TestProcesses.run(payload);
    assertThat(positive.exitCode())
        .isZero();
    assertThat(positive.output())
        .contains("DEVICE_READ_OK");
    SandboxExecResult result = TestProcesses.run(PayloadPtyTestSupport.launch(temporary, mode, ownPty,
        "pty-check", payload));
    String output = PayloadPtyTestSupport.output(temporary, result);
    PayloadPtyTestSupport.closed(temporary, result, output);
    assertThat(Files.readString(temporary.resolve("status")))
        .isNotIn("Optional[0]", "Optional.empty");
    assertThat(output)
        .contains("Operation not permitted")
        .doesNotContain("DEVICE_READ_OK");
    PayloadPtyTestSupport.modes(temporary, mode);
  }
}
