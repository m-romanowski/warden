package dev.marcinromanowski.warden.probe;

import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.core.OsSandboxedProcessLauncher;
import java.nio.file.Path;

public final class ModulePathLauncherProbe {

  private ModulePathLauncherProbe() {
  }

  private static HostTools hostTools() {
    if (System.getProperty("os.name")
        .startsWith("Mac")) {
      return new MacOsHostTools(Path.of("/usr/bin/sandbox-exec"), Path.of("/usr/sbin/netstat"));
    }
    return LinuxHostTools.builder()
        .sudo(Path.of("/usr/bin/sudo"))
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .build();
  }

  public static void main(String[] arguments) {
    String constructed;
    try {
      new OsSandboxedProcessLauncher(hostTools(), message -> {});
      constructed = "constructed";
    } catch (RuntimeException | Error refused) {
      constructed = "THREW " + refused;
    }
    System.out.println("run construct=" + constructed + " module=" + OsSandboxedProcessLauncher.class.getModule()
        .getName());
    System.out.flush();
    Runtime.getRuntime()
        .halt(0);
  }
}
