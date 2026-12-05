package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class TemporaryDirectoryEntries {

  private TemporaryDirectoryEntries() {
  }

  static Set<String> wardenEntries() throws IOException {
    try (Stream<Path> entries = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
      return entries.map(entry -> String.valueOf(entry.getFileName()))
          .filter(name -> name.startsWith("warden-"))
          .collect(Collectors.toSet());
    }
  }
}
