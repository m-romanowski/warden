package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record ReplacementScene(Path kept, Path other, String below) {

  Path keptFile() {
    return kept.resolve(below);
  }

  Path otherFile() {
    return other.resolve(below);
  }

  Path keptMovedAside() {
    return kept.resolveSibling(kept.getFileName() + "-aside");
  }

  Path keptFileMovedAside() {
    Path file = keptFile();
    return file.resolveSibling("moved-aside");
  }
}
