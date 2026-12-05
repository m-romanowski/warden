package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record BootstrapGrant(String tree, String modes) {

  private static final String PATTERN_CHARACTERS = "*?[]{}";

  BootstrapGrant {
    Preconditions.nonBlank(tree, "tree");
    Preconditions.nonBlank(modes, "modes");
    if (!tree.startsWith("/")) {
      throw new IllegalArgumentException("A bootstrap grant names an absolute tree: " + tree);
    }
    for (char character : PATTERN_CHARACTERS.toCharArray()) {
      if (tree.indexOf(character) >= 0) {
        String message = "A bootstrap grant's tree is compared against a mount path, so it carries"
            + " no pattern character. Offending tree: " + tree;
        throw new IllegalArgumentException(message);
      }
    }
  }

  String clause() {
    return tree + "/** " + modes;
  }

  Path treePath() {
    return Path.of(tree);
  }
}
