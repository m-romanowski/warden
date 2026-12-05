package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record NamespaceOwnedPath(String flag, String name) {

  Path path() {
    return Path.of(name);
  }

  boolean theKernelFillsIt() {
    return !"--tmpfs".equals(flag);
  }
}
