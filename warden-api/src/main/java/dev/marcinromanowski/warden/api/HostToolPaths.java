package dev.marcinromanowski.warden.api;

import java.nio.file.Path;
import java.util.regex.Pattern;

final class HostToolPaths {

  private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

  private HostToolPaths() {
  }

  static Path absolute(Path path, String tool) {
    Path given = Preconditions.nonNull(path, tool);
    if (!given.isAbsolute()) {
      throw new IllegalArgumentException(tool + " is given as \"" + given + "\", which is not an absolute path. warden searches no"
          + " PATH and no working directory, so name the file by its absolute path");
    }
    if (!given.equals(given.normalize())) {
      throw new IllegalArgumentException(tool + " is given as \"" + given + "\", which holds a \".\" or \"..\" segment. Name the file"
          + " without one, because the path given is the path warden checks");
    }
    return given;
  }

  static String sha256(String digest, String tool) {
    String given = Preconditions.nonNull(digest, tool + " sha256");
    if (!SHA256.matcher(given)
        .matches()) {
      throw new IllegalArgumentException("the sha256 given for " + tool + " is not 64 lowercase hexadecimal digits");
    }
    return given;
  }

  static IllegalStateException missing(String set, String tool) {
    return new IllegalStateException(set + " needs the absolute path of " + tool + ". warden looks nothing up on PATH, so the"
        + " embedding application names every host tool warden runs");
  }
}
