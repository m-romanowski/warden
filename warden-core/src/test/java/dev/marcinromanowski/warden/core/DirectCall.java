package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record DirectCall(String label, DirectOperation operation, Path first, Path second) {

  static DirectCall read(String label, Path file) {
    return new DirectCall(label, DirectOperation.READ, file, file);
  }

  static DirectCall write(String label, Path file) {
    return new DirectCall(label, DirectOperation.WRITE, file, file);
  }

  static DirectCall mkdir(String label, Path directory) {
    return new DirectCall(label, DirectOperation.MKDIR, directory, directory);
  }
}
