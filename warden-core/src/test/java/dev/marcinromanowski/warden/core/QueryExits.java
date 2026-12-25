package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

record QueryExits(Path command, Path exitLog) {

  private static final String VERDICT = "-an";

  static QueryExits around(Path netstat, Path directory) throws IOException {
    Path exitLog = Files.createFile(Files.createDirectories(directory)
        .resolve("query-exits"));
    Path command = directory.resolve("netstat");
    Files.writeString(command, "#!/bin/sh\n" + netstat + " \"$@\"\nstatus=$?\necho \"$1\" >> '" + exitLog + "'\nexit $status\n");
    Files.setPosixFilePermissions(command, PosixFilePermissions.fromString("rwx------"));
    return new QueryExits(command, exitLog);
  }

  long verdictsEnded() {
    try {
      return Files.readAllLines(exitLog)
          .stream()
          .filter(VERDICT::equals)
          .count();
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }
}
