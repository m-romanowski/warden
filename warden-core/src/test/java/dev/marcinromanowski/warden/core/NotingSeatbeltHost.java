package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

final class NotingSeatbeltHost implements SeatbeltLaunchHost {

  private final KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
  final AtomicReference<List<String>> command = new AtomicReference<>();
  final AtomicReference<String> profileIdentity = new AtomicReference<>();

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    kernel.refuseWhereForbidden(sandboxExec);
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl) {
    command.set(List.copyOf(wrappedCommand));
    Path profile = Path.of(wrappedCommand.get(2));
    try {
      profileIdentity.set(String.valueOf(Files.getAttribute(profile, "unix:ino", LinkOption.NOFOLLOW_LINKS)));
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
