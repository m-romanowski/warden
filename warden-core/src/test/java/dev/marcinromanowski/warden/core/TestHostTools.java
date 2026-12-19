package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class TestHostTools {

  static final Path SUDO = Path.of("/usr/bin/sudo");
  static final Path NETSTAT = Path.of("/usr/sbin/netstat");
  static final int ORDINARY_UID = 1000;
  static final HostToolFacts TRUSTED_FACTS = new TrustedHostToolFacts();
  static final HostToolFacts FACTS_OF_THIS_PLATFORM = CurrentPlatform.current()
      .startsWith("linux") ? HostToolFacts.ON_LINUX : HostToolFacts.ON_MACOS;

  private TestHostTools() {
  }

  static HostTools forThisHost() {
    return CurrentPlatform.current()
        .startsWith("linux") ? linux() : macOs();
  }

  static LinuxHostTools linux() {
    return LinuxHostTools.builder()
        .sudo(SUDO)
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .build();
  }

  static LinuxHostTools shellForEveryTool() {
    Path shell = Path.of("/bin/sh");
    return LinuxHostTools.builder()
        .sudo(SUDO)
        .bwrap(shell)
        .socat(shell)
        .sleep(shell)
        .shell(shell)
        .build();
  }

  static LinuxHostTools with(LinuxHostTools tools, String tool, Path path, String sha256) {
    Map<String, String> copied = new HashMap<>(tools.copiedSha256());
    copied.put(tool, sha256);
    return new LinuxHostTools(tools.sudo(), tool.equals("bwrap") ? path : tools.bwrap(), tool.equals("socat") ? path : tools.socat(),
        tool.equals("sleep") ? path : tools.sleep(), tool.equals("shell") ? path : tools.shell(), copied);
  }

  static LinuxHostTools withPath(LinuxHostTools tools, String tool, Path path) {
    return new LinuxHostTools(tools.sudo(), tool.equals("bwrap") ? path : tools.bwrap(), tool.equals("socat") ? path : tools.socat(),
        tool.equals("sleep") ? path : tools.sleep(), tool.equals("shell") ? path : tools.shell(), tools.copiedSha256());
  }

  static NetstatPortListeners netstat(SandboxTimeouts timeouts) {
    return new NetstatPortListeners(NETSTAT, timeouts.bindGuardQueryTimeout());
  }

  static Supplier<PortListeners> netstatQueries(SandboxTimeouts timeouts) {
    return () -> netstat(timeouts);
  }

  static MacOsHostTools macOs() {
    return MacOsHostTools.builder()
        .sandboxExec(Path.of("/usr/bin/sandbox-exec"))
        .netstat(Path.of("/usr/sbin/netstat"))
        .build();
  }

  static BwrapSandboxedProcessLauncher trustedLauncher(Consumer<String> diagnostics, BwrapLaunchHost host) {
    return trustedLauncher(shellForEveryTool(), diagnostics, host);
  }

  static BwrapSandboxedProcessLauncher trustedLauncher(LinuxHostTools tools, Consumer<String> diagnostics, BwrapLaunchHost host) {
    return new BwrapSandboxedProcessLauncher(tools, diagnostics, host, TRUSTED_FACTS, () -> ORDINARY_UID);
  }

  static OsSandboxedProcessLauncher trustedMacOsLauncher(Consumer<String> diagnostics, SeatbeltLaunchHost host) {
    return OsSandboxedProcessLauncher.launchingThrough(macOs(), diagnostics, host, TRUSTED_FACTS);
  }

  static OsSandboxedProcessLauncher macOsLauncherWithoutOffLoopbackHolds(MacOsHostTools tools, SeatbeltLaunchHost host,
      HostToolFacts facts) {
    return OsSandboxedProcessLauncher.launchingThrough(tools, _ -> {}, SeatbeltServiceGrants.DECIDED, host, facts,
        new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ProxyBudgetLedger.ofThisLoader(), List::of,
            WildcardHolds.forThisPlatform(), new SandboxSocketAddressResolver()));
  }
}
