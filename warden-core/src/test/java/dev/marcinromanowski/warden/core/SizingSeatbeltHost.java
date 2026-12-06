package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongConsumer;

final class SizingSeatbeltHost implements SeatbeltLaunchHost {

  private final AtomicLong bytes = new AtomicLong(-1);

  static long bytesOf(SandboxLaunchRequest request) {
    SizingSeatbeltHost host = new SizingSeatbeltHost();
    catchThrowable(() -> TestHostTools.trustedMacOsLauncher(_ -> {}, host)
        .launch(request));
    return host.bytes.get();
  }

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    bytes.set(OsSandboxedProcessLauncher.argumentBytes(OsSandboxedProcessLauncher.monitoredProcessBuilder(request, wrappedCommand,
        proxyUrl, socketDirectory)));
    throw new IllegalStateException("sized");
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    throw new IllegalStateException("no control plane here");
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
}
