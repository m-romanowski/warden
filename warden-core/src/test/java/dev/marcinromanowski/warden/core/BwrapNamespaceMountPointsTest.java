package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.File;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;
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
    Set<Path> nothingBehind = new LinkedHashSet<>(BootstrapPathsOnThisHost.NAMESPACE_OWNED);
    BootstrapPathsOnThisHost.absent()
        .forEach(nothingBehind::add);

    assertThat(BwrapArgvGenerator.pathsThisBootstrapMountsOver())
        .containsAll(BootstrapPathsOnThisHost.NAMESPACE_OWNED);
    assertThat(BootstrapPathsOnThisHost.present())
        .isNotEmpty();
    assertThat(BwrapArgvGenerator.pathsNothingBindsContentOver())
        .containsExactlyInAnyOrderElementsOf(nothingBehind);
  }

  private static SandboxLaunchRequest requestMountingTheToolchain() {
    return SandboxLaunchRequest.command("agent")
        .sandboxRoot(SANDBOX_ROOT)
        .logFile(new File("/tmp/launch.log"))
        .mountReadOnly(DECLARED_MOUNT)
        .build();
  }
}
