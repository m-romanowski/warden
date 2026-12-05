package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

final class ProfileCapturingSeatbeltHost implements SeatbeltLaunchHost {

  private final KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
  private final AtomicReference<String> handed = new AtomicReference<>();

  Optional<String> handedProfile() {
    return Optional.ofNullable(handed.get());
  }

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    kernel.refuseWhereForbidden(sandboxExec);
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl) {
    String flag = wrappedCommand.get(1);
    String profile = wrappedCommand.get(2);
    try {
      handed.set(flag.equals("-p") ? profile : Files.readString(Path.of(profile)));
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
    return kernel.start(request, wrappedCommand, proxyUrl);
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return kernel.portListeners(timeouts, netstat);
  }
}
