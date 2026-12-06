package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.function.LongConsumer;

record UsersTemporaryDirectoryHost(SeatbeltLaunchHost kernel) implements SeatbeltLaunchHost {

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    return kernel.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return kernel.portListeners(timeouts, netstat);
  }

  @Override
  public Path userTemporaryDirectory(Path getconf, SandboxTimeouts timeouts) {
    return UserTemporaryDirectories.ofThisUser();
  }

  @Override
  public SeatbeltFilePlace filePlace(Path userTemporaryDirectory) {
    return UserTemporaryDirectories.filePlace();
  }
}
