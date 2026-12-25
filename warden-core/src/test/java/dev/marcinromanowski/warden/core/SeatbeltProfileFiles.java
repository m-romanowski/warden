package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class SeatbeltProfileFiles {

  private static final Pattern OF_THIS_JVM = Pattern.compile("\\.warden-[a-z-]+(\\d+-)?" + ProcessHandle.current()
      .pid() + "-\\d+-[^-]+");

  private SeatbeltProfileFiles() {
  }

  static String prefix() {
    return SeatbeltProfileFile.NAME_PREFIX + UserTemporaryDirectories.launchingUser()
        .uid() + "-";
  }

  static Set<String> ofThisJvmIn(Path directory) throws IOException {
    try (Stream<Path> files = Files.list(directory)) {
      return files.map(file -> file.getFileName()
              .toString())
          .filter(name -> OF_THIS_JVM.matcher(name)
              .matches())
          .collect(Collectors.toSet());
    }
  }

  static Set<String> ofThisJvmBeside(Path userTemporaryDirectory) throws IOException {
    return ofThisJvmIn(userTemporaryDirectory.getParent())
        .stream()
        .filter(name -> name.startsWith(prefix()))
        .collect(Collectors.toSet());
  }

  static Set<String> ofThisJvm() throws IOException {
    return ofThisJvmBeside(UserTemporaryDirectories.ofThisUser());
  }
}
