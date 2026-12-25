package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PatternDirectories;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.condition.OS;

record WriteDenyForm(WriteDeny shape, PatternDirectories directories) {

  static Stream<WriteDenyForm> all() {
    return Stream.of(WriteDeny.values())
        .flatMap(shape -> Stream.of(PatternDirectories.values())
            .filter(directories -> directories == PatternDirectories.HELD || shape.namesDirectoryAboveWhatItCovers())
            .map(directories -> new WriteDenyForm(shape, directories)));
  }

  List<FilesystemRule> over(Path file) {
    return shape.targets(file)
        .stream()
        .map(target -> FilesystemRule.deny(target, "changed outside the sandbox alone", AccessKind.WRITE))
        .map(held -> movable() ? held.lettingItsDirectoriesMove() : held)
        .toList();
  }

  boolean movable() {
    return directories == PatternDirectories.MOVABLE;
  }

  boolean letsTheFileOutWith(RenamedThing directory) {
    return movable() && shape.namesAbove(directory);
  }

  boolean letsOwnContentTake(RenamedThing directory, DirectOperation operation) {
    if (operation == DirectOperation.SYMLINK) {
      return shape.namesAbove(directory) || shape.coversTheContentsOf(directory);
    }
    return shape.namesAbove(directory) && (movable() || OS.MAC.isCurrentOs());
  }

  boolean letsThePayloadIn(WayToTheDeniedPath way) {
    if (way.leavesTheNameFree()) {
      return letsOwnContentTake(RenamedThing.THE_FIRST_DIRECTORY_NAMED, way.lastStep());
    }
    return movable() && way.movesOrFillsTheNamedDirectory();
  }

  @Override
  public String toString() {
    return shape + " " + directories;
  }
}
