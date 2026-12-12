package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessLauncherWiringTest {

  @TempDir
  private Path temporary;

  @Test
  void launchUsesTheRequestsProfileCheckTimeoutAndItsOwnTemporaryDirectory() throws Exception {
    Path parent = Files.createDirectory(temporary.resolve("launcher"))
        .toRealPath();
    Duration timeout = Duration.ofMillis(37);
    SandboxLaunchRequest request = request()
        .timeouts(SandboxTimeouts.defaults()
            .withPrivilegedCommand(Duration.ofMinutes(9))
            .withMacOsProfileCheck(timeout))
        .build();
    StubProcess check = new StubProcess();
    StubProcess payload = new StubProcess();
    List<Path> outputs = new ArrayList<>();
    List<SeatbeltCommand> profiles = new ArrayList<>();
    SeatbeltProfileCheck verifier = (profile, directory, bound) -> {
      profiles.add(profile);
      assertThat(profile.flag())
          .isEqualTo(SeatbeltCommand.PROFILE_TEXT);
      assertThat(directory.getParent())
          .isEqualTo(parent.resolve(LauncherSessionDirectory.NAME));
      SeatbeltProfileValidator.verify(profile, directory, bound, (_, output) -> {
        outputs.add(output);
        assertThat(output.getParent())
            .isEqualTo(directory);
        assertThat(output)
            .exists();
        return check;
      });
    };
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, parent, UnaryOperator.identity(),
        verifier, (supplied, command, port, directory, enroll) -> {
          assertThat(supplied)
              .isSameAs(request);
          assertThat(command)
              .containsExactlyElementsOf(profiles.getFirst()
                  .wrap(List.of("/usr/bin/true")));
          assertThat(port)
              .startsWith("http://");
          assertThat(directory.getParent())
              .isEqualTo(parent.resolve(LauncherSessionDirectory.NAME));
          assertThat(outputs)
              .singleElement()
              .satisfies(path -> assertThat(path)
                  .doesNotExist());
          enroll.accept(42);
          return payload;
        }, new StubDirectoryAcl(), StubMacOsLaunchAccess::new);

    try (SandboxedProcess process = launcher.launch(request)) {
      assertThat(process.isAlive())
          .isTrue();
      assertThat(check.waitedNanos)
          .containsExactly(timeout.toNanos());
    }
    assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
        .isEmpty();
    assertThat(payload.isAlive())
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void lateLaunchFailureKillsTheStartedPayloadAndReleasesAllFiles(boolean error) throws IOException {
    Path parent = Files.createDirectory(temporary.resolve("launcher"))
        .toRealPath();
    Throwable refusal = error ? new LinkageError("late failure") : new IllegalStateException("late failure");
    StubProcess payload = new StubProcess();
    Consumer<String> diagnostics = message -> {
      if (message.startsWith("sandboxed process started")) {
        fail(refusal);
      }
    };
    SeatbeltProfileCheck verifier = (profile, directory, timeout) ->
        SeatbeltProfileValidator.verify(profile, directory, timeout, (_, _) -> new StubProcess());
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(diagnostics, parent, UnaryOperator.identity(),
        verifier, (_, _, _, _, enroll) -> {
          enroll.accept(42);
          return payload;
        }, new StubDirectoryAcl(), StubMacOsLaunchAccess::new);

    assertThatThrownBy(() -> launcher.launch(request()
        .build()))
        .isSameAs(refusal);
    assertThat(payload.graceful)
        .isEqualTo(1);
    assertThat(payload.isAlive())
        .isFalse();
    assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
        .isEmpty();
  }

  @Test
  void anErrorBeforeProfileCreationReleasesTheSessionDirectory() throws IOException {
    Path parent = Files.createDirectory(temporary.resolve("launcher"))
        .toRealPath();
    LinkageError refusal = new LinkageError("profile generation failed");
    UnaryOperator<String> transform = _ -> {
      throw refusal;
    };
    OsSandboxedProcessLauncher launcher = SessionSocketTestSupport.launcher(_ -> {}, parent, transform);

    assertThatThrownBy(() -> launcher.launch(request()
        .build()))
        .isSameAs(refusal);
    assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"symlink", "file", "mode"})
  void eachLaunchRefusesAnUnsafeReplacementOfTheLauncherDirectory(String replacement) throws Exception {
    Path parent = Files.createDirectory(temporary.resolve("launcher"));
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, parent, UnaryOperator.identity(),
        (_, _, _) -> {}, (_, _, _, _, enroll) -> {
          enroll.accept(42);
          return new StubProcess();
        }, new StubDirectoryAcl(), StubMacOsLaunchAccess::new);
    try (SandboxedProcess process = launcher.launch(request()
        .build())) {
      assertThat(process.isAlive())
          .isTrue();
    }
    Path protectedDirectory = parent.resolve(LauncherSessionDirectory.NAME);
    Files.delete(protectedDirectory);
    switch (replacement) {
      case "symlink" -> Files.createSymbolicLink(protectedDirectory, temporary);
      case "file" -> Files.createFile(protectedDirectory);
      default -> Files.createDirectory(protectedDirectory,
          java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
              java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x")));
    }

    assertThatThrownBy(() -> launcher.launch(request()
        .build()))
        .isInstanceOf(dev.marcinromanowski.warden.api.SandboxEstablishmentException.class)
        .hasMessageContaining(replacement.equals("mode") ? "mode 0700" : "real directory");
  }

  @Test
  void launchReclaimsAnAbandonedSessionBeforeItsProxyBindsItsPort() throws Exception {
    Path parent = Files.createDirectory(temporary.resolve("launcher"))
        .toRealPath();
    SessionSocketDirectory abandoned = LauncherSessionDirectory.create(parent, new StubDirectoryAcl());
    MacOsSessionOwner owner = MacOsSessionOwner.create(abandoned.path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new,
        SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofSeconds(1)), _ -> {});
    owner.enroll(42);
    owner.release();
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(diagnostics::add, parent, UnaryOperator.identity(),
        (_, _, _) -> {}, (_, _, _, _, enroll) -> {
          enroll.accept(42);
          return new StubProcess();
        }, new StubDirectoryAcl(), StubMacOsLaunchAccess::new);

    try (SandboxedProcess process = launcher.launch(request()
        .build())) {
      assertThat(diagnostics)
          .filteredOn(line -> line.startsWith("Reclaimed abandoned macOS session ") || line.startsWith("proxy started "))
          .extracting(line -> line.substring(0, line.indexOf(' ')))
          .containsExactly("Reclaimed", "proxy");
      assertThat(abandoned.path())
          .doesNotExist();
      assertThat(process.isAlive())
          .isTrue();
    }
  }

  @Test
  void anInterruptedLaunchRefusesAndRestoresTheThreadsInterruptFlag() {
    try {
      Thread.currentThread()
          .interrupt();
      assertThatThrownBy(() -> SessionSocketTestSupport.launcher(_ -> {}, temporary, UnaryOperator.identity())
          .launch(request()
              .build()))
          .isInstanceOf(dev.marcinromanowski.warden.api.SandboxEstablishmentException.class);
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
    } finally {
      Thread.interrupted();
    }
  }

  private dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder request() {
    return SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(temporary)
        .workingDirectory(temporary.toFile())
        .logFile(temporary.resolve("launch.log")
            .toFile());
  }

  private static List<Path> children(Path parent) throws IOException {
    try (var children = Files.list(parent)) {
      return children.toList();
    }
  }

  private static void fail(Throwable refusal) {
    if (refusal instanceof Error error) {
      throw error;
    }
    throw (RuntimeException) refusal;
  }

}
