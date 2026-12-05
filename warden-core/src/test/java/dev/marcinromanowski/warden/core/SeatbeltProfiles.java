package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.util.List;
import java.util.Optional;

final class SeatbeltProfiles {

  private SeatbeltProfiles() {
  }

  static String generate(List<FilesystemRule> rules, int proxyPort, Optional<Integer> listenPort, SeatbeltServiceGrants grants) {
    return SeatbeltProfileGenerator.generate(rules, proxyPort, listenPort, grants, UserTemporaryDirectories.filePlace());
  }
}
