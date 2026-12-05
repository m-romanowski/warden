package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.PosixFileAttributes;

record OpenedSeatbeltPlace(SecureDirectoryStream<Path> handle, Path directory, PosixFileAttributes attributes) {

  void requireOwnedBy(LaunchingUser user) {
    SeatbeltPlaceCheck.requireOwnedBy(directory, attributes, user);
  }
}
