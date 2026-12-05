package dev.marcinromanowski.warden.core;

import java.util.Map;
import java.util.Optional;

final class TrampolineExit {

  private static final int EXEC = 64;
  private static final int LAST_ERRNO_TOLD = 40;
  private static final Map<Integer, String> REASONS = Map.of(
      EXEC, "it could not start the session's bwrap",
      110, "it could not close the descriptors it was started with",
      111, "it got no memfd for the payload's environment",
      112, "the memfd for the payload's environment is not descriptor 3",
      113, "it could not read or set the file size limit or its signal",
      114, "it could not write the payload's environment",
      115, "the hard file size limit is below the size of the payload's environment",
      116, "it could not seal the payload's environment"
  );

  private TrampolineExit() {
  }

  static Optional<String> reasonOf(int exit) {
    if (exit > EXEC && exit <= EXEC + LAST_ERRNO_TOLD) {
      return Optional.of(REASONS.get(EXEC) + " (errno " + (exit - EXEC) + ")");
    }
    return Optional.ofNullable(REASONS.get(exit));
  }
}
