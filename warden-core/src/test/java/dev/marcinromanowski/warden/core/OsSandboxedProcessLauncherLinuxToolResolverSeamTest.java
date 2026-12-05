package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class OsSandboxedProcessLauncherLinuxToolResolverSeamTest {

  private static final String OS_NAME_PROPERTY = "os.name";
  private static final String OS_ARCH_PROPERTY = "os.arch";

  @Test
  void usesTheInjectedLinuxToolResolverInsteadOfThePathDefault(@TempDir Path tempDirParameter) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    File logFile = Files.createTempFile("warden-linux-resolver-seam-", ".log")
        .toFile();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile)
        .build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(
        _ -> {},
        name -> {
          throw new IllegalStateException("injected resolver reached for " + name);
        }
    );

    withSpoofedLinuxPlatform(
        () -> assertThatThrownBy(() -> launcher.launch(request))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("injected resolver reached for bwrap")
    );
  }

  @Test
  void refusesTheDeclaredMountTheBootstrapGrantsBeforeResolvingTools(@TempDir Path tempDirParameter)
      throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    File logFile = Files.createTempFile("warden-linux-mount-boundary-", ".log")
        .toFile();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile)
        .mountReadWrite(Path.of("/usr/lib"))
        .build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(
        _ -> {},
        name -> {
          throw new IllegalStateException("injected resolver reached for " + name);
        }
    );

    withSpoofedLinuxPlatform(
        () -> assertThatThrownBy(() -> launcher.launch(request))
            .isInstanceOf(SandboxRuleRejectedException.class)
            .hasMessageContaining("path mount at /usr/lib shares a name with /usr/lib")
    );
  }

  @Test
  void refusesTheSandboxRootTheBootstrapGrantsBeforeResolvingTools() throws IOException {
    File logFile = Files.createTempFile("warden-linux-root-boundary-", ".log")
        .toFile();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(Path.of("/usr/share"))
        .logFile(logFile)
        .build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(
        _ -> {},
        name -> {
          throw new IllegalStateException("injected resolver reached for " + name);
        }
    );

    withSpoofedLinuxPlatform(
        () -> assertThatThrownBy(() -> launcher.launch(request))
            .isInstanceOf(SandboxRuleRejectedException.class)
            .hasMessageContaining("sandbox root at /usr/share shares a name with /usr/share")
    );
  }

  @Test
  void refusesTheDeclaredMountSpelledThroughLinkBeforeResolvingTools(@TempDir Path tempDirParameter)
      throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path real = Files.createDirectory(workspaceRoot.resolve("real"));
    Files.createSymbolicLink(workspaceRoot.resolve("link"), real);
    File logFile = Files.createTempFile("warden-linux-mount-spelling-", ".log")
        .toFile();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile)
        .mountReadWrite(workspaceRoot.resolve("link"))
        .build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(
        _ -> {},
        name -> {
          throw new IllegalStateException("injected resolver reached for " + name);
        }
    );

    withSpoofedLinuxPlatform(
        () -> assertThatThrownBy(() -> launcher.launch(request))
            .isInstanceOf(SandboxRuleRejectedException.class)
            .hasMessageContaining(real.toString())
    );
  }

  @Test
  void refusesTheSandboxRootNothingResolvesBeforeResolvingTools(@TempDir Path tempDirParameter)
      throws IOException {
    Path absent = tempDirParameter.toRealPath()
        .resolve("absent");
    File logFile = Files.createTempFile("warden-linux-root-resolving-", ".log")
        .toFile();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(absent)
        .logFile(logFile)
        .build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(
        _ -> {},
        name -> {
          throw new IllegalStateException("injected resolver reached for " + name);
        }
    );

    withSpoofedLinuxPlatform(
        () -> assertThatThrownBy(() -> launcher.launch(request))
            .isInstanceOf(SandboxRuleRejectedException.class)
            .hasMessageContaining("sandbox root at " + absent)
    );
  }

  private static void withSpoofedLinuxPlatform(Runnable body) {
    String originalOsName = System.getProperty(OS_NAME_PROPERTY);
    String originalOsArch = System.getProperty(OS_ARCH_PROPERTY);
    System.setProperty(OS_NAME_PROPERTY, "Linux");
    System.setProperty(OS_ARCH_PROPERTY, "amd64");
    try {
      body.run();
    } finally {
      System.setProperty(OS_NAME_PROPERTY, originalOsName);
      System.setProperty(OS_ARCH_PROPERTY, originalOsArch);
    }
  }
}
