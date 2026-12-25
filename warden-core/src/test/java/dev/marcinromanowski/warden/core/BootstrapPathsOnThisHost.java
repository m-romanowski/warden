package dev.marcinromanowski.warden.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.stream.Stream;

final class BootstrapPathsOnThisHost {

  static final Set<Path> NAMESPACE_OWNED = Set.of(Path.of("/proc"), Path.of("/dev"), Path.of("/tmp"));

  private BootstrapPathsOnThisHost() {
  }

  static Stream<Path> present() {
    return bootstrapPaths()
        .filter(Files::exists);
  }

  static Stream<Path> absent() {
    return bootstrapPaths()
        .filter(path -> !Files.exists(path));
  }

  private static Stream<Path> bootstrapPaths() {
    return BwrapArgvGenerator.pathsThisBootstrapMountsOver()
        .stream()
        .filter(path -> !NAMESPACE_OWNED.contains(path))
        .sorted();
  }
}
