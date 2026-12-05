package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

final class LoadedProfiles {

  static final Path ON_THIS_HOST = Path.of("/sys/kernel/security/apparmor/policy/profiles");
  static final String ENFORCE = "enforce";

  private static final String NAME = "name";
  private static final String MODE = "mode";

  private LoadedProfiles() {
  }

  static void requireEnforced(Path profiles, AppArmorSessionProfileNames names) {
    Map<String, String> loaded = modes(profiles, names);
    for (String name : List.of(names.bwrapProfile(), names.unprivilegedProfile(), names.sessionProfile())) {
      String mode = loaded.get(name);
      if (mode == null) {
        throw new SandboxEstablishmentException("The policy helper reported the session's policy loaded, and the kernel lists no profile "
            + name + ", so no sandbox is launched");
      }
      if (!mode.equals(ENFORCE)) {
        throw new SandboxEstablishmentException("The kernel lists the session's profile " + name + " in " + mode + " mode, not " + ENFORCE
            + ", so no sandbox is launched");
      }
    }
  }

  static void requireAbsent(Path profiles, AppArmorSessionProfileNames names) {
    Map<String, String> loaded = modes(profiles, names);
    if (!loaded.isEmpty()) {
      throw new SandboxEstablishmentException("The policy helper reported the session's policy removed, and the kernel still lists "
          + loaded.keySet()
          .stream()
          .sorted()
          .toList());
    }
  }

  private static Map<String, String> modes(Path profiles, AppArmorSessionProfileNames names) {
    Map<String, String> found = new HashMap<>();
    try (Stream<Path> entries = Files.list(profiles)) {
      for (Path entry : entries.toList()) {
        Optional<String> name = unlessVanished(entry.resolve(NAME));
        if (name.isPresent() && names.carriedBy(name.get())) {
          unlessVanished(entry.resolve(MODE))
              .ifPresent(mode -> found.put(name.get(), mode));
        }
      }
    } catch (IOException | RuntimeException unreadable) {
      throw new SandboxEstablishmentException("The kernel's list of loaded AppArmor profiles under " + profiles + " cannot be read, so"
          + " warden cannot tell whether the session's policy is loaded: " + unreadable);
    }
    return found;
  }

  private static Optional<String> unlessVanished(Path file) throws IOException {
    try {
      return Optional.of(read(file));
    } catch (NoSuchFileException vanished) {
      return Optional.empty();
    }
  }

  private static String read(Path file) throws IOException {
    return Files.readString(file, StandardCharsets.UTF_8)
        .strip();
  }
}
