package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

record RecordingSeatbeltHost(Consumer<List<String>> started) implements SeatbeltLaunchHost {

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    started.getClass();
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    started.accept(wrappedCommand);
    throw new IllegalStateException("started");
  }

  @Override
  public Path userTemporaryDirectory(Path getconf, SandboxTimeouts timeouts) {
    return UserTemporaryDirectories.ofThisUser();
  }

  @Override
  public SeatbeltFilePlace filePlace(Path userTemporaryDirectory) {
    return UserTemporaryDirectories.filePlace();
  }

  @Override
  public MacOsLaunchServices services() {
    return TestLaunchServices.stubbed();
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    throw new IllegalStateException("no control plane here");
  }
}
