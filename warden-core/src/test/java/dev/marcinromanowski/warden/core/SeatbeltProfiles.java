package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

final class SeatbeltProfiles {

  private SeatbeltProfiles() {
  }

  static String generate(List<FilesystemRule> rules, int proxyPort, Optional<Integer> listenPort) {
    return generate(rules, proxyPort, listenPort, SeatbeltServiceGrants.DECIDED);
  }

  static String generate(List<FilesystemRule> rules, int proxyPort, Optional<Integer> listenPort, Path socketDirectory) {
    return SeatbeltProfileGenerator.generate(rules, proxyPort, listenPort, SeatbeltServiceGrants.DECIDED,
        UserTemporaryDirectories.filePlace(), socketDirectory);
  }

  static String generate(SandboxLaunchRequest request, int proxyPort, Optional<Integer> listenPort, Path socketDirectory) {
    return SeatbeltProfileGenerator.generate(request, SeatbeltProfileGenerator.expansionOf(request), proxyPort, listenPort,
        SeatbeltServiceGrants.DECIDED, UserTemporaryDirectories.filePlace(), socketDirectory);
  }

  static String generate(List<FilesystemRule> rules, int proxyPort, Optional<Integer> listenPort, SeatbeltServiceGrants grants) {
    return SeatbeltProfileGenerator.generate(rules, proxyPort, listenPort, grants, UserTemporaryDirectories.filePlace());
  }
}
