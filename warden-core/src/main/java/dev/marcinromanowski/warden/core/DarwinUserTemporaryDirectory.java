package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

final class DarwinUserTemporaryDirectory {

  static final Path GETCONF = Path.of("/usr/bin/getconf");
  static final String VARIABLE = "DARWIN_USER_TEMP_DIR";

  private static final Map<Path, Path> KNOWN = new HashMap<>();

  private DarwinUserTemporaryDirectory() {
  }

  static Path of(Path getconf, Duration limit) {
    return of(getconf, limit, DarwinUserTemporaryDirectory::started);
  }

  static synchronized Path of(Path getconf, Duration limit, Function<List<String>, Process> starter) {
    Path known = KNOWN.get(getconf);
    if (known == null) {
      known = asked(getconf, limit, starter);
      KNOWN.put(getconf, known);
    }
    return known;
  }

  private static Process started(List<String> command) {
    ProcessStartPolicy.refuseWhereForbidden(DarwinUserTemporaryDirectory.class, command);
    try {
      return EmptyEnvironment.builderFor(command)
          .redirectErrorStream(true)
          .start();
    } catch (IOException failed) {
      throw new SandboxEstablishmentException("Failed to start " + command, failed);
    }
  }

  private static Path asked(Path getconf, Duration limit, Function<List<String>, Process> starter) {
    List<String> command = List.of(getconf.toString(), VARIABLE);
    Process process = starter.apply(command);
    try {
      if (!ProcessWaits.exitedWithinThroughInterrupts(process, limit)) {
        throw new SandboxEstablishmentException(command + " did not answer within " + limit + ", so warden learns no " + VARIABLE
            + ". Nothing was started");
      }
      String answer = new String(process.getInputStream()
          .readAllBytes(), StandardCharsets.UTF_8)
          .strip();
      if (process.exitValue() != 0) {
        throw new SandboxEstablishmentException(command + " exited " + process.exitValue() + " and printed \"" + answer + "\". Nothing"
            + " was started");
      }
      Path directory = Path.of(answer);
      if (!directory.isAbsolute()) {
        throw new SandboxEstablishmentException(command + " printed \"" + answer + "\", which names no absolute directory. Nothing was"
            + " started");
      }
      return directory;
    } catch (IOException failed) {
      throw new SandboxEstablishmentException("Failed to read the answer of " + command, failed);
    } finally {
      process.destroyForcibly();
    }
  }
}
