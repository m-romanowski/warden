package dev.marcinromanowski.warden.core;

import java.util.Map;
import java.util.Optional;

final class TrampolineExit {

  private static final int EXEC = 64;
  private static final int LAST_ERRNO_TOLD = 40;
  private static final Map<Integer, String> REASONS = Map.ofEntries(
      Map.entry(EXEC, "it could not start the session's bwrap"),
      Map.entry(110, "it could not close the descriptors it was started with"),
      Map.entry(111, "it got no memfd for the payload's environment"),
      Map.entry(112, "the memfd for the payload's environment is not descriptor 3"),
      Map.entry(113, "it could not read or set the file size limit or its signal"),
      Map.entry(114, "it could not write the payload's environment"),
      Map.entry(115, "the hard file size limit is below the size of the payload's environment"),
      Map.entry(116, "it could not seal the payload's environment"),
      Map.entry(117, "it could not open the session's gate"),
      Map.entry(118, "the session's gate is not descriptor 4"),
      Map.entry(119, "it could not make the session's gate block")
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
