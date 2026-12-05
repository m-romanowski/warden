package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxRefusalTest {

  @Test
  void launchRefusedByTheProcessStartPropertyLeavesTheSessionsDirectoryAsItFoundIt(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .build();
    List<String> before = sessionEntries();
    String previous = System.getProperty(KernelEnvironment.PROCESS_START_PROPERTY);
    System.setProperty(KernelEnvironment.PROCESS_START_PROPERTY, KernelEnvironment.REFUSE_PROCESS_START);
    try {
      assertThatThrownBy(() -> new OsSandboxedProcessLauncher(TestHostTools.forThisHost()).launch(request))
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessage("warden.processStart=refuse forbids BwrapSandboxedProcessLauncher starting bwrap")
          .hasNoSuppressedExceptions();
    } finally {
      if (previous == null) {
        System.clearProperty(KernelEnvironment.PROCESS_START_PROPERTY);
      } else {
        System.setProperty(KernelEnvironment.PROCESS_START_PROPERTY, previous);
      }
    }

    assertThat(sessionEntries())
        .isEqualTo(before);
  }

  private static List<String> sessionEntries() throws IOException {
    try (Stream<Path> listed = Files.list(BwrapSessionStore.SESSIONS_DIRECTORY)) {
      return listed.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }
}
