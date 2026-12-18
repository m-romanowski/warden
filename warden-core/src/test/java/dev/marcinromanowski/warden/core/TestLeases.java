package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

final class TestLeases {

  private TestLeases() {
  }

  static MacOsSessionLease acquired(Path directory) throws IOException {
    return acquired(directory, MacOsSessionMetadata.FILE_NAME);
  }

  static MacOsSessionLease acquired(Path directory, String name) throws IOException {
    return switch (MacOsSessionLease.acquire(directory, name, CurrentPlatform.current(), () -> {})) {
      case MacOsSessionLease.Acquired acquired -> acquired.lease();
      case MacOsSessionLease.Busy _ -> throw new IllegalStateException("the session record of " + directory + " is busy");
      case MacOsSessionLease.Gone _ -> throw new IllegalStateException("the session record of " + directory + " is gone");
    };
  }

  static String answer(Path directory) {
    return answer(directory, () -> {});
  }

  static String answer(Path directory, Runnable afterTheOpen) {
    return answer(directory, MacOsSessionMetadata.FILE_NAME, afterTheOpen);
  }

  static String answer(Path directory, String name) {
    return answer(directory, name, () -> {});
  }

  static String answer(Path directory, String name, Runnable afterTheOpen) {
    try {
      return switch (MacOsSessionLease.acquire(directory, name, CurrentPlatform.current(), afterTheOpen)) {
        case MacOsSessionLease.Gone _ -> "GONE";
        case MacOsSessionLease.Busy _ -> "BUSY";
        case MacOsSessionLease.Acquired acquired -> {
          acquired.lease()
              .release();
          yield "ACQUIRED";
        }
      };
    } catch (IOException | RuntimeException failed) {
      return "THROWN " + failed;
    }
  }
}
