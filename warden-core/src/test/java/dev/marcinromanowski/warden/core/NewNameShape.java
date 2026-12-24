package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.List;

enum NewNameShape {
  A_HARD_LINK(DirectOperation.LINK),
  A_HARD_LINK_IN_ANOTHER_GRANTED_DIRECTORY(DirectOperation.LINK),
  A_CLONE(DirectOperation.CLONEFILEAT),
  THE_FILE_RENAMED(DirectOperation.RENAME),
  ITS_DIRECTORY_RENAMED(DirectOperation.RENAME);

  private final DirectOperation operation;

  NewNameShape(DirectOperation operation) {
    this.operation = operation;
  }

  boolean makesHardLink() {
    return operation == DirectOperation.LINK;
  }

  List<DirectCall> calls(String who, Path file, Path freeName) {
    boolean wholeDirectory = this == ITS_DIRECTORY_RENAMED;
    Path named = wholeDirectory ? file.getParent() : file;
    Path readThere = wholeDirectory ? freeName.resolve(file.getFileName()) : freeName;
    return List.of(
        new DirectCall(who + " new name", operation, named, freeName),
        DirectCall.read(who + " by the new name", readThere)
    );
  }
}
