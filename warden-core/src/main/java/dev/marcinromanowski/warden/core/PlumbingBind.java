package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record PlumbingBind(Path source, Path inSandbox) {

  PlumbingBind {
    Preconditions.nonNull(source, "source");
    Preconditions.nonNull(inSandbox, "inSandbox");
  }
}
