package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongConsumer;

final class HoldingSeatbeltHost implements SeatbeltLaunchHost {

  private static final Duration HOLD_LIMIT = Duration.ofSeconds(60);

  private final KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
  private final Path temporary;
  final CountDownLatch held = new CountDownLatch(1);
  final CountDownLatch release = new CountDownLatch(1);
  final AtomicReference<Path> profile = new AtomicReference<>();
  final AtomicReference<String> readAtTheStart = new AtomicReference<>();

  HoldingSeatbeltHost(Path temporary) {
    this.temporary = temporary;
  }

  @Override
  public void refuseWhereForbidden(Path sandboxExec) {
    kernel.refuseWhereForbidden(sandboxExec);
  }

  @Override
  public Path userTemporaryDirectory(Path getconf, SandboxTimeouts timeouts) {
    return temporary;
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot) {
    profile.set(Path.of(SeatbeltArgv.profile(wrappedCommand)));
    held.countDown();
    try {
      release.await(HOLD_LIMIT.toSeconds(), TimeUnit.SECONDS);
      readAtTheStart.set(Files.readString(profile.get()));
    } catch (InterruptedException | IOException stopped) {
      throw new IllegalStateException(stopped);
    }
    return kernel.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
  }

  @Override
  public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
    return kernel.portListeners(timeouts, netstat);
  }
}
