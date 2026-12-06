package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;

final class MacOsUserTemporaryDirectory {

  private MacOsUserTemporaryDirectory() {}

  static Path path() {
    try {
      return ResolvedDenySpellings.asTheKernelNamesIt(UserTemporaryDirectories.ofThisUser()
          .toRealPath());
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }
}
