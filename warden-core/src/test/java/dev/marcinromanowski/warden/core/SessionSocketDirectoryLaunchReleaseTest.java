package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class SessionSocketDirectoryLaunchReleaseTest {

  private static final String PROCESS_START = KernelEnvironment.PROCESS_START_PROPERTY;

  @TempDir
  private Path temporary;

  private String previous;

  @BeforeEach
  void refuseProcessStarts() {
    previous = System.getProperty(PROCESS_START);
    System.setProperty(PROCESS_START, KernelEnvironment.REFUSE_PROCESS_START);
  }

  @AfterEach
  void restoreTheProperty() throws IOException {
    if (previous == null) {
      System.clearProperty(PROCESS_START);
    } else {
      System.setProperty(PROCESS_START, previous);
    }
    try (Stream<Path> paths = Files.walk(temporary)) {
      for (Path path : paths.filter(Files::isDirectory)
          .toList()) {
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"));
      }
    }
  }

  @Test
  void ruleListTheGeneratorRejectsReleasesTheSessionDirectory() throws IOException {
    Path parent = Files.createDirectory(temporary.resolve("parent"));
    SandboxLaunchRequest request = request()
        .denyFilesystem(RulePath.literal(temporary.resolve("locked")), "lock only", AccessKind.LOCK)
        .build();

    assertThatThrownBy(() -> launcher(parent, UnaryOperator.identity())
        .launch(request))
        .isInstanceOf(SandboxRuleRejectedException.class);
    assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
        .isEmpty();
  }

  @Test
  void refusedProfileCheckReleasesTheSessionDirectory() throws IOException {
    Path parent = Files.createDirectory(temporary.resolve("parent"));

    assertThatThrownBy(() -> launcher(parent, UnaryOperator.identity())
        .launch(request()
        .build()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden.processStart=refuse forbids SeatbeltProfileValidator starting sandbox-exec");
    assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
        .isEmpty();
  }

  @Test
  void missingTemporaryDirectoryRefusesTheLaunchWithTheEstablishmentException() {
    assertThatThrownBy(() -> launcher(temporary.resolve("absent"), UnaryOperator.identity())
        .launch(request()
        .build()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Failed to prepare launcher session directory");
  }

  @Test
  void sessionDirectoryThatCannotBeRemovedDoesNotReplaceTheLaunchRefusal() throws IOException {
    Path parent = Files.createDirectory(temporary.resolve("parent"));
    UnaryOperator<String> plantUnremovableEntry = profile -> {
      try {
        Path directory = children(parent.resolve(LauncherSessionDirectory.NAME))
            .getFirst();
        Path stuck = Files.createDirectory(directory.resolve("stuck"));
        Files.writeString(stuck.resolve("file"), "x");
        Files.setPosixFilePermissions(stuck, PosixFilePermissions.fromString("r-x------"));
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      }
      return profile;
    };

    assertThatThrownBy(() -> launcher(parent, plantUnremovableEntry)
        .launch(request()
        .build()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden.processStart=refuse forbids SeatbeltProfileValidator starting sandbox-exec")
        .satisfies(failure -> assertThat(failure.getSuppressed())
            .singleElement()
            .isInstanceOf(UncheckedIOException.class));
  }

  private OsSandboxedProcessLauncher launcher(Path parent, UnaryOperator<String> transform) {
    return SessionSocketTestSupport.launcher(_ -> {}, parent, transform);
  }

  private dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder request() {
    return SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(temporary)
        .workingDirectory(temporary.toFile())
        .logFile(temporary.resolve("launch.log")
            .toFile());
  }

  private static List<Path> children(Path parent) throws IOException {
    try (Stream<Path> children = Files.list(parent)) {
      return children.toList();
    }
  }
}
