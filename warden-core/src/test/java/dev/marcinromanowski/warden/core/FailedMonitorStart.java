package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

record FailedMonitorStart(Path elsewhere, Process monitor, Thread start, AtomicReference<Throwable> thrown) {
  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(5);
  private static final Duration BOUND = Duration.ofSeconds(10);
  private static final int ENDPOINT = 3;
  private static final int STARTUP_MILLIS = 5;

  static FailedMonitorStart begin(Path base, MacOsProcessAccess access) throws Exception {
    Path elsewhere = Files.createDirectories(base)
        .resolve("elsewhere");
    CompletableFuture<Process> started = new CompletableFuture<>();
    AtomicReference<Throwable> thrown = new AtomicReference<>();
    Thread start = Thread.ofPlatform()
        .daemon()
        .start(() -> thrown.set(catchThrowable(() -> MacOsSessionControl.start(TestProcesses.builder(List.of("/usr/bin/true")),
            Files.createDirectories(base.resolve("ws")), LAUNCH_TIMEOUT, prepared -> {
              List<String> command = new ArrayList<>(prepared.command());
              command.set(ENDPOINT, elsewhere.toString());
              command.set(STARTUP_MILLIS, Long.toString(Duration.ofMinutes(10)
                  .toMillis()));
              prepared.command(command);
              started.complete(TestProcesses.startBuilder(prepared));
              return new TerminalBackendProcess(new ConsumersBackend(started.join()));
            }, TerminalMode.NONE, _ -> {}, monitor -> ProcInfoBackendExit.at(monitor.pid(), access)))));
    return new FailedMonitorStart(elsewhere, started.get(BOUND.toSeconds(), TimeUnit.SECONDS), start, thrown);
  }
}
