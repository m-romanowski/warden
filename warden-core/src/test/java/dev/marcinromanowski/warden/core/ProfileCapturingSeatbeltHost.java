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
import java.util.function.LongConsumer;

final class ProfileCapturingSeatbeltHost implements SeatbeltLaunchHost {

  private final KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
  private final AtomicReference<String> handed = new AtomicReference<>();
  private final AtomicReference<Path> directory = new AtomicReference<>();

  Optional<String> handedProfile() {
    return Optional.ofNullable(handed.get());
  }

  Optional<Path> socketDirectory() {
    return Optional.ofNullable(directory.get());
  }

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    kernel.refuseWhereForbidden(sandboxExec);
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    String flag = SeatbeltArgv.flag(wrappedCommand);
    String profile = SeatbeltArgv.profile(wrappedCommand);
    directory.set(socketDirectory);
    try {
      handed.set(flag.equals("-p") ? profile : Files.readString(Path.of(profile)));
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
    return kernel.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return kernel.portListeners(timeouts, netstat);
  }
}
