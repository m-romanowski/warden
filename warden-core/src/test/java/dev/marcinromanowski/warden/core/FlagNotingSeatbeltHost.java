package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongConsumer;

final class FlagNotingSeatbeltHost implements SeatbeltLaunchHost {

  private final KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
  final AtomicReference<String> flag = new AtomicReference<>("none");

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    kernel.refuseWhereForbidden(sandboxExec);
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    flag.set(SeatbeltArgv.flag(wrappedCommand));
    return kernel.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return kernel.portListeners(timeouts, netstat);
  }
}
