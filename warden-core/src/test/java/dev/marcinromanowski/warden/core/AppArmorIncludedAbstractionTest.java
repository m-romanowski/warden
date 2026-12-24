package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorIncludedAbstractionTest {

  private static final Duration TIMEOUT = Duration.ofSeconds(30);
  private static final String SEP = "---SEP---";
  private static final String HOME = System.getProperty("user.home");
  private static final Path WORKSPACE = Path.of(HOME, "warden-abstraction-probe");
  private static final Path RUNNABLE = Path.of(HOME, "warden-abstraction-runnable");
  private static final Path PRIVATE = Path.of(HOME, ".Private");

  @AfterEach
  void removeEveryDirectoryThisPlanted() throws IOException {
    deleteTree(PRIVATE);
    deleteTree(WORKSPACE);
    deleteTree(RUNNABLE);
  }

  @Test
  void refusesEveryLetterTheIncludedAbstractionWouldHaveGrantedUnderPrivate() throws IOException {
    Files.createDirectories(WORKSPACE);
    Files.createDirectories(RUNNABLE);
    Files.createDirectories(PRIVATE);
    Files.writeString(WORKSPACE.resolve("pub.txt"), "GRANT-IS-LIVE");
    Files.copy(Path.of("/bin/cat"), PRIVATE.resolve("mycat"));
    PRIVATE.resolve("mycat")
        .toFile()
        .setExecutable(true);

    String command = "cp /bin/cat " + RUNNABLE + "/mycat 2>&1; " + RUNNABLE + "/mycat "
        + WORKSPACE + "/pub.txt 2>&1; echo " + SEP + "; "
        + PRIVATE + "/mycat " + WORKSPACE + "/pub.txt 2>&1; echo " + SEP + "; "
        + "cat " + PRIVATE + "/mycat > /dev/null 2>&1; echo READ=$?; echo " + SEP + "; "
        + "ln " + PRIVATE + "/mycat " + WORKSPACE + "/hardlink 2>&1; echo LINK=$?; echo " + SEP
        + "; echo PAYLOAD-RAN";
    Path logFile = Files.createTempFile("included-abstraction-", ".log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(Path.of(HOME))
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(HOME), "workspace rw"))
        .filesystemRule(FilesystemRule.allow(
            RulePath.tree(RUNNABLE), "the live control, where exec is granted",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE
        ))
        .build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    String output;
    try {
      try (SandboxedProcess process = launcher.launch(request)) {
        process.waitFor(TIMEOUT);
      }
      output = Files.readString(logFile);
    } finally {
      Files.deleteIfExists(logFile);
    }
    String[] parts = output.split(SEP);

    assertThat(output)
        .contains("PAYLOAD-RAN");
    assertThat(parts[0])
        .contains("GRANT-IS-LIVE");
    assertThat(parts[1])
        .doesNotContain("GRANT-IS-LIVE");
    assertThat(parts[2])
        .doesNotContain("READ=0");
    assertThat(parts[3])
        .doesNotContain("LINK=0");
  }

  @Test
  void readsThroughItsExceptionUnderPrivateAndNothingBesideIt() throws IOException {
    Files.createDirectories(WORKSPACE);
    Files.createDirectories(PRIVATE);
    Files.writeString(WORKSPACE.resolve("pub.txt"), "GRANT-IS-LIVE");
    Files.writeString(PRIVATE.resolve("kept"), "EXCEPTED-BYTES");
    Files.writeString(PRIVATE.resolve("neighbour"), "NEIGHBOUR-BYTES");
    Path logFile = Files.createTempFile("excepted-private-", ".log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "cat " + WORKSPACE + "/pub.txt; cat " + PRIVATE
        + "/kept; echo appended >> " + PRIVATE + "/kept || echo WRITE-REFUSED; cat " + PRIVATE + "/neighbour; echo PAYLOAD-RAN")
        .sandboxRoot(Path.of(HOME))
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(HOME), "workspace rw"))
        .filesystemRule(FilesystemRule.exception(RulePath.literal(PRIVATE.resolve("kept")), "the one kept", AccessKind.READ))
        .build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    String output;
    try {
      try (SandboxedProcess process = launcher.launch(request)) {
        process.waitFor(TIMEOUT);
      }
      output = Files.readString(logFile);
    } finally {
      Files.deleteIfExists(logFile);
    }

    assertThat(output)
        .contains("GRANT-IS-LIVE", "EXCEPTED-BYTES", "WRITE-REFUSED", "PAYLOAD-RAN")
        .doesNotContain("NEIGHBOUR-BYTES");
    assertThat(PRIVATE.resolve("kept"))
        .hasContent("EXCEPTED-BYTES");
  }

  private static void deleteTree(Path directory) throws IOException {
    if (!Files.exists(directory)) {
      return;
    }
    try (Stream<Path> entries = Files.walk(directory)) {
      for (Path entry : entries.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }
}
