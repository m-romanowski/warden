package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class SeatbeltProfileFiles {

  private SeatbeltProfileFiles() {
  }

  static String prefix() {
    return SeatbeltProfileFile.NAME_PREFIX + UserTemporaryDirectories.launchingUser()
        .uid() + "-";
  }

  static Set<String> beside(Path userTemporaryDirectory) throws IOException {
    try (Stream<Path> files = Files.list(userTemporaryDirectory.getParent())) {
      return files.map(file -> file.getFileName()
              .toString())
          .filter(name -> name.startsWith(prefix()))
          .collect(Collectors.toSet());
    }
  }

  static Set<String> ofThisUser() throws IOException {
    return beside(UserTemporaryDirectories.ofThisUser());
  }
}
