package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.List;

record WalkedHostTool(String tool, Path given, Path target, List<Path> hops, List<Path> ownedByTheUser) {

  boolean rootOnly() {
    return ownedByTheUser.isEmpty();
  }
}
