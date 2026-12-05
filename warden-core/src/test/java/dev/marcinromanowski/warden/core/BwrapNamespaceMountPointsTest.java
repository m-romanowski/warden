package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class BwrapNamespaceMountPointsTest {

  private static final Path SANDBOX_ROOT = Path.of("/tmp/workspace");
  private static final Path DECLARED_MOUNT = Path.of("/opt/toolchain");

  @Test
  void keepsTheSandboxRootTheCallerNamed() {
    assertThat(BwrapSandboxedProcessLauncher.namespaceMountPoints(requestMountingTheToolchain()))
        .contains(SANDBOX_ROOT);
  }

  @Test
  void keepsEveryPathThisBootstrapMountsOver() {
    Set<Path> bootstrap = BwrapArgvGenerator.pathsThisBootstrapMountsOver();

    assertThat(BwrapSandboxedProcessLauncher.namespaceMountPoints(requestMountingTheToolchain()))
        .containsAll(bootstrap);
  }

  @Test
  void keepsTheDeclaredMountTheCallerNamed() {
    SandboxLaunchRequest request = requestMountingTheToolchain();

    assertThat(request.pathMounts())
        .anySatisfy(mount -> assertThat(mount.path())
            .isEqualTo(DECLARED_MOUNT)
        );
    assertThat(BwrapSandboxedProcessLauncher.namespaceMountPoints(request))
        .contains(DECLARED_MOUNT);
  }

  @Test
  void separatesTheNamesNothingBindsContentOverFromTheRest() {
    Set<Path> kept = BwrapArgvGenerator.pathsThisBootstrapMountsOver();
    Set<Path> empty = BwrapArgvGenerator.pathsNothingBindsContentOver();
    Set<Path> absentOnThisHost = kept.stream()
        .filter(mountPoint -> !Files.exists(mountPoint))
        .collect(Collectors.toUnmodifiableSet());
    Set<Path> presentOnThisHost = kept.stream()
        .filter(Files::exists)
        .collect(Collectors.toUnmodifiableSet());

    assertThat(absentOnThisHost)
        .isNotEmpty();
    assertThat(presentOnThisHost)
        .isNotEmpty();
    assertThat(empty)
        .containsAll(absentOnThisHost);
    assertThat(empty)
        .contains(Path.of("/proc"), Path.of("/dev"), Path.of("/tmp"));
    assertThat(empty)
        .doesNotContainAnyElementsOf(presentOnThisHost.stream()
            .filter(mountPoint -> !Set.of(Path.of("/proc"), Path.of("/dev"), Path.of("/tmp"))
                .contains(mountPoint))
            .toList());
  }

  private static SandboxLaunchRequest requestMountingTheToolchain() {
    return SandboxLaunchRequest.command("agent")
        .sandboxRoot(SANDBOX_ROOT)
        .logFile(new File("/tmp/launch.log"))
        .mountReadOnly(DECLARED_MOUNT)
        .build();
  }
}
