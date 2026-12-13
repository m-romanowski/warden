package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

final class ProtocolMonitorFixture {

  private ProtocolMonitorFixture() {
  }

  static MacOsSessionProcess embedded(Path temporary, String mode, UnaryOperator<Process> consumersBackend) throws IOException {
    Path fixture = Files.createTempFile(temporary, "protocol-monitor", ".pl");
    try (InputStream source = ProtocolMonitorFixture.class.getResourceAsStream("/unix-sockets/protocol-monitor.pl")) {
      Files.copy(source, fixture, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }
    AtomicReference<Process> started = new AtomicReference<>();
    Process process = MacOsSessionControl.start(TestProcesses.builder(List.of("/bin/true")),
        Files.createDirectories(Files.createTempDirectory(temporary, "ws-protocol")), Duration.ofSeconds(5), prepared -> {
          String endpoint = prepared.command()
              .get(3);
          prepared.command(List.of("/usr/bin/perl", fixture.toString(), endpoint, mode));
          started.set(TestProcesses.startBuilder(prepared));
          return new TerminalBackendProcess(consumersBackend.apply(started.get()));
        }, TerminalMode.NONE, _ -> {}, _ -> BackendExit.of(started.get()));
    return (MacOsSessionProcess) process;
  }
}
