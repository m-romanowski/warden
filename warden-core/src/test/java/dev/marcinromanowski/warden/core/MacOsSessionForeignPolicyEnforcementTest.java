package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionForeignPolicyEnforcementTest {

  @TempDir
  private Path temporary;

  @ParameterizedTest
  @CsvSource({"true,last-character", "false,last-character", "false,allow-default", "false,deny-directory"})
  void unrelatedPoliciesAreExcludedBeforeQueriesOrByTheSignatureAndSurvivePublicClose(boolean older, String policy)
      throws Exception {
    AtomicReference<Path> directory = new AtomicReference<>();
    Path privateTemporary = Files.createDirectory(temporary.resolve("own-temporary"));
    var launcher = MacOsLaunchers.of(_ -> {}, privateTemporary, UnaryOperator.identity(),
        (command, output, timeout) -> {
          directory.set(output);
          MacOsOwnershipFixtures.keep(command, temporary.resolve(MacOsOwnershipFixtures.PROFILE));
          SeatbeltProfileValidator.verify(command, output, timeout);
        }, OsSandboxedProcessLauncher::startProcess, new MacOsDirectoryAcl());
    Process foreign = older ? foreign(policy, null) : null;
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    MacOsProcessSnapshot identity = null;
    try {
      try (var process = launcher.launch(SandboxLaunchRequest.command("/bin/cat")
          .sandboxRoot(temporary)
          .logFile(temporary.resolve("payload.log")
              .toFile())
          .build())) {
        MacOsProcessSnapshot root = kernel.identity(Math.toIntExact(process.pid()));
        if (foreign == null) {
          foreign = foreign(policy, directory.get());
        }
        identity = kernel.identity(Math.toIntExact(foreign.pid()));
        assertThat(Long.compareUnsigned(identity.uniqueId(), root.uniqueId()) < 0)
            .isEqualTo(older);
        var ownerRoot = new MacOsSessionRoot(root.pid(), root.uid(), root.uniqueId(), kernel.bootSession());
        var signature = MacOsOwnershipFixtures.signature(temporary.resolve(MacOsOwnershipFixtures.PROFILE), directory.get());
        var observed = new MacOsSessionMembership(kernel, ownerRoot, signature)
            .observe(identity.pid());
        assertThat(observed.match())
            .isEqualTo(MacOsSessionMatch.NONE);
        System.out.println("FOREIGN policy=" + policy + " older=" + older + " root=" + root + " unrelated=" + identity);
      }
      assertThat(foreign.isAlive())
          .isTrue();
      assertThat(identity.sameProcess(kernel.identity(identity.pid())))
          .isTrue();
      foreign.getOutputStream()
          .close();
      assertThat(foreign.waitFor(Duration.ofSeconds(3)))
          .isTrue();
      assertThat(foreign.exitValue())
          .isZero();
    } finally {
      if (foreign != null && foreign.isAlive()) {
        foreign.destroyForcibly();
        foreign.waitFor(Duration.ofSeconds(3));
      }
    }
  }

  private Process foreign(String kind, Path directory) throws Exception {
    String rule = switch (kind) {
      case "last-character" -> "(deny file-read-data (regex #\"^.*/[^/]*[0-7]$\"))";
      case "deny-directory" -> "(deny file-read-data (subpath " + SbplString.literal(directory.toString()) + "))";
      case "allow-default" -> "";
      default -> throw new IllegalStateException(kind);
    };
    Path policy = temporary.resolve("foreign.sb");
    Files.writeString(policy, "(version 1)(allow default)" + rule);
    Path log = temporary.resolve("foreign.log");
    Process process = TestProcesses.startLogging(List.of("/usr/bin/sandbox-exec", "-f", policy.toString(), "/bin/cat"), log);
    try {
      process.getOutputStream()
          .write("READY\n".getBytes(StandardCharsets.US_ASCII));
      process.getOutputStream()
          .flush();
      MacOsOwnershipFixtures.await(() -> {
        try {
          return Files.exists(log) && Files.readString(log)
              .contains("READY");
        } catch (java.io.IOException failure) {
          throw new java.io.UncheckedIOException(failure);
        }
      }, "Unrelated sandbox did not reach cat exec");
      return process;
    } catch (Throwable failure) {
      process.destroyForcibly();
      process.waitFor(Duration.ofSeconds(3));
      throw failure;
    }
  }

}
