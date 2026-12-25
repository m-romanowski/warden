package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

enum RenamedThing {
  THE_FILE(5),
  THE_DIRECTORY_IT_LIES_IN(4),
  THE_DIRECTORY_ABOVE_THAT(3),
  THE_FIRST_DIRECTORY_NAMED(2),
  THE_DIRECTORY_ABOVE_ALL_NAMED(1);

  private final int depth;

  RenamedThing(int depth) {
    this.depth = depth;
  }

  Path of(Path workspace, String file) {
    return workspace.resolve(Path.of(file)
        .subpath(0, depth));
  }
}
