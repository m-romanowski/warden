package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class UnsupportedPlatformLaunchTest {
  @ParameterizedTest
  @CsvSource({"Windows 11,windows-x64", "FreeBSD,freebsd-x64", "Unknown OS,unknown os-x64"})
  void unsupportedSystemsRefuseBeforePreparingProfilesOrStartingProcesses(
      String system,
      String platform,
      @TempDir Path temporary
  ) throws IOException {
    var request = SandboxLaunchRequest.command("/nonexistent-warden-platform-probe")
        .sandboxRoot(temporary)
        .logFile(temporary.resolve("payload.log")
        .toFile())
        .build();
    var launcher = MacOsLaunchers.of(_ -> {},
        temporary,
        _ -> {
          throw new IllegalStateException("unsupported system reached profile preparation");
        },
        (_, _, _) -> {
          throw new IllegalStateException("unsupported system reached profile validation");
        },
        (_, _, _, _, enroll) -> {
          throw new IllegalStateException("unsupported system reached process launch");
        },
        new StubDirectoryAcl());
    String originalSystem = System.getProperty("os.name");
    String originalArchitecture = System.getProperty("os.arch");
    try {
      System.setProperty("os.name", system);
      System.setProperty("os.arch", "amd64");
      assertThatThrownBy(() -> launcher.launch(request))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessage("OsSandboxedProcessLauncher only supports macOS (darwin-*) and Linux (linux-*); current"
              + " platform is " + platform)
          .hasNoCause();
      try (var children = Files.list(temporary)) {
        assertThat(children)
            .isEmpty();
      }
    } finally {
      System.setProperty("os.name", originalSystem);
      System.setProperty("os.arch", originalArchitecture);
    }
  }
}
