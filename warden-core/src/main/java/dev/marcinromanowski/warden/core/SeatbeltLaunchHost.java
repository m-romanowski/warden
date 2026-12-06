package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.function.LongConsumer;

interface SeatbeltLaunchHost {

  void refuseWhereForbidden(Path sandboxExec);

  Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
      LongConsumer enrollRoot);

  PortListeners portListeners(SandboxTimeouts timeouts, Path netstat);

  default MacOsLaunchServices services() {
    return MacOsLaunchServices.defaults();
  }

  default Path userTemporaryDirectory(Path getconf, SandboxTimeouts timeouts) {
    return DarwinUserTemporaryDirectory.of(getconf, timeouts.privilegedCommand());
  }

  default SeatbeltFilePlace filePlace(Path userTemporaryDirectory) {
    return SeatbeltFilePlaces.OF_THIS_JVM.of(userTemporaryDirectory);
  }

  default void writeProfile(SeekableByteChannel channel, String text) throws IOException {
    ByteBuffer bytes = ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8));
    while (bytes.hasRemaining()) {
      channel.write(bytes);
    }
  }
}
