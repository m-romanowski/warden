package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;

final class KernelSeatbeltLaunchHost implements SeatbeltLaunchHost {

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    ProcessStartPolicy.refuseWhereForbidden(OsSandboxedProcessLauncher.class, sandboxExec.toString());
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl) {
    return OsSandboxedProcessLauncher.startProcess(request, wrappedCommand, proxyUrl);
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return new NetstatPortListeners(netstat, timeouts.bindGuardQueryTimeout());
  }
}
