package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

final class LinuxSessionState {

  private LinuxSessionState() {
  }

  static List<String> sessionEntries() throws IOException {
    try (Stream<Path> listed = Files.list(BwrapSessionStore.SESSIONS_DIRECTORY)) {
      return listed.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }

  static List<String> wardenProfiles() throws IOException {
    return wardenProfiles(Path.of("/sys/kernel/security/apparmor/policy/profiles"));
  }

  static List<String> wardenProfiles(Path profilesDirectory) throws IOException {
    List<String> names = new ArrayList<>();
    try (Stream<Path> profiles = Files.list(profilesDirectory)) {
      for (Path profile : profiles.toList()) {
        nameOf(profile)
            .filter(name -> name.contains("warden"))
            .ifPresent(names::add);
      }
    }
    return names.stream()
        .sorted()
        .toList();
  }

  private static Optional<String> nameOf(Path profile) throws IOException {
    try {
      return Optional.of(Files.readString(profile.resolve("name"))
          .strip());
    } catch (NoSuchFileException unloaded) {
      return Optional.empty();
    }
  }
}
