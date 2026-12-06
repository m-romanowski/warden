package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.function.LongConsumer;

final class KernelSeatbeltLaunchHost implements SeatbeltLaunchHost {

  private final MacOsProcessStarter starter;

  KernelSeatbeltLaunchHost() {
    this(OsSandboxedProcessLauncher::startProcess);
  }

  KernelSeatbeltLaunchHost(MacOsProcessStarter starter) {
    this.starter = Preconditions.nonNull(starter, "starter");
  }

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    ProcessStartPolicy.refuseWhereForbidden(OsSandboxedProcessLauncher.class, sandboxExec.toString());
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    return starter.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return new NetstatPortListeners(netstat, timeouts.bindGuardQueryTimeout());
  }
}
