package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Function;
import java.util.function.LongConsumer;
import java.util.function.Supplier;

final class StubSeatbeltLaunchHost implements SeatbeltLaunchHost {

  private final Supplier<Process> process;
  private final Function<SandboxTimeouts, PortListeners> portListeners;

  StubSeatbeltLaunchHost(Supplier<Process> process) {
    this(process, timeouts -> TestHostTools.netstat(timeouts));
  }

  StubSeatbeltLaunchHost(Supplier<Process> process, Function<SandboxTimeouts, PortListeners> portListeners) {
    this.process = process;
    this.portListeners = portListeners;
  }

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    return;
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    enrollRoot.accept(TestLaunchServices.ENROLLED_ROOT);
    return process.get();
  }

  @Override
  public MacOsLaunchServices services() {
    return TestLaunchServices.stubbed();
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
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return portListeners.apply(timeouts);
  }
}
