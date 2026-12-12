package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionOwnershipEnforcementTest {

  @TempDir
  private Path temporary;

  @ParameterizedTest
  @CsvSource({"NONE,close,false", "INHERIT,close,false", "EMBEDDED,close,false",
      "NONE,sweep,false", "INHERIT,sweep,false", "EMBEDDED,sweep,false",
      "NONE,close,true", "INHERIT,close,true", "EMBEDDED,close,true",
      "NONE,sweep,true", "INHERIT,sweep,true", "EMBEDDED,sweep,true"})
  void publicCleanupReapsTheRootBeforeFindingTheDetachedLeafWhoseIntermediateGenerationWasMissed(
      String mode,
      String operation,
      boolean repeatedlyExec
  ) throws Exception {
    Path root = temporary.toRealPath();
    if (repeatedlyExec) {
      Files.writeString(root.resolve("repeat-exec"), "enabled");
    }
    for (String name : List.of("payload.c", "cleanup-driver.py", "embedded-backend.py")) {
      try (var input = getClass()
          .getResourceAsStream("/unix-sockets/ownership/" + name)) {
        Files.copy(input, root.resolve(name));
      }
    }
    Path binary = root.resolve("payload");
    var compiled = TestProcesses.run(List.of("/usr/bin/clang", "-Wall", "-Wextra", "-Werror",
        root.resolve("payload.c")
            .toString(), "-o", binary.toString()));
    assertThat(compiled.exitCode())
        .isZero();
    var command = new ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I", root.resolve("cleanup-driver.py")
        .toString(),
        root.toString(), binary.toString(), mode, operation));
    command.addAll(MacOsOwnershipFixtures.java(MacOsSessionCloseMain.class));
    Path log = root.resolve("harness.log");
    Process process = TestProcesses.startLogging(command, log);
    try {
      assertThat(process.waitFor(Duration.ofSeconds(85)))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
    } finally {
      if (process.isAlive()) {
        process.destroy();
        process.waitFor(Duration.ofSeconds(3));
      }
      System.out.println("Ownership cleanup artifacts " + root + "\n" + Files.readString(log));
      for (String name : List.of("result.json", "marker-write.json", "control-protection.json", "ancestry-before-cleanup.json",
          "driver-output", "sweep-output", "sweep-result.json", "payload.log", "payload-steps",
          "embedded-backend.log", "embedded-output", "embedded-modes.json")) {
        if (Files.exists(root.resolve(name))) {
          System.out.println(name + "\n" + new String(Files.readAllBytes(root.resolve(name)), StandardCharsets.UTF_8));
        }
      }
    }
  }

  @Test
  void missingNativeAccessRefusesBeforePayloadExecAndReleasesTheSession() throws Exception {
    var command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "-cp", System.getProperty("java.class.path"), MacOsOwnershipNoNativeAccessMain.class.getName(), temporary.toString());
    var result = TestProcesses.run(command);

    assertThat("exit " + result.exitCode() + "\n" + result.output())
        .startsWith("exit 0\n");
    assertThat(result.output())
        .contains("NATIVE_ACCESS_REFUSED_BEFORE_EXEC")
        .doesNotContain("WARNING: A restricted method");
  }

  @Test
  void oneHundredImmediatelyExitingRootsAreEnrolledBeforeExec() {
    for (int index = 0; index < 100; index++) {
      var request = SandboxLaunchRequest.command("/usr/bin/true")
          .sandboxRoot(temporary)
          .logFile(temporary.resolve("fast.log")
              .toFile())
          .build();
      try (var process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
          .launch(request)) {
        assertThat(process.waitFor(Duration.ofSeconds(3)))
            .isTrue();
        assertThat(process.exitCode())
            .isEqualTo(Optional.of(0));
      }
    }
  }

}
