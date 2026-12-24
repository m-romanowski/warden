package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.DirectOperation.LINK;
import static dev.marcinromanowski.warden.core.DirectOperation.RENAME;
import static dev.marcinromanowski.warden.core.DirectOperation.SYMLINK;

import java.util.List;

enum ReplacementShape {
  ANOTHER_DIRECTORY_RENAMED_OVER_THE_PARENT,
  ANOTHER_DIRECTORY_RENAMED_OVER_THE_GRANDPARENT,
  THE_FILE_RENAMED_ONTO_THE_PATH,
  THE_FILE_RENAMED_INTO_A_NEW_PARENT,
  A_HARD_LINK_AT_THE_PATH,
  A_HARD_LINK_IN_A_NEW_PARENT,
  A_SYMBOLIC_LINK_AT_THE_PATH,
  A_SYMBOLIC_LINK_IN_A_NEW_PARENT,
  A_SYMBOLIC_LINK_AS_THE_PARENT;

  String belowTheReplacedDirectory(String file) {
    return this == ANOTHER_DIRECTORY_RENAMED_OVER_THE_GRANDPARENT ? "fixtures/" + file : file;
  }

  boolean makesHardLink() {
    return this == A_HARD_LINK_AT_THE_PATH || this == A_HARD_LINK_IN_A_NEW_PARENT;
  }

  boolean movesTheParentAside() {
    return this != THE_FILE_RENAMED_ONTO_THE_PATH && this != A_HARD_LINK_AT_THE_PATH && this != A_SYMBOLIC_LINK_AT_THE_PATH;
  }

  boolean makesNewParent() {
    return this == THE_FILE_RENAMED_INTO_A_NEW_PARENT || this == A_HARD_LINK_IN_A_NEW_PARENT || this == A_SYMBOLIC_LINK_IN_A_NEW_PARENT;
  }

  List<DirectCall> calls(String who, ReplacementScene scene) {
    DirectCall parentAside = new DirectCall(who + " parent aside", RENAME, scene.kept(), scene.keptMovedAside());
    DirectCall newParent = DirectCall.mkdir(who + " new parent", scene.kept());
    DirectCall fileAside = new DirectCall(who + " file aside", RENAME, scene.keptFile(), scene.keptFileMovedAside());
    DirectCall fileMoved = new DirectCall(who + " replacement", RENAME, scene.otherFile(), scene.keptFile());
    DirectCall fileLinked = new DirectCall(who + " replacement", LINK, scene.otherFile(), scene.keptFile());
    DirectCall filePointedAt = new DirectCall(who + " replacement", SYMLINK, scene.otherFile(), scene.keptFile());
    return switch (this) {
      case ANOTHER_DIRECTORY_RENAMED_OVER_THE_PARENT, ANOTHER_DIRECTORY_RENAMED_OVER_THE_GRANDPARENT ->
          List.of(parentAside, new DirectCall(who + " replacement", RENAME, scene.other(), scene.kept()));
      case THE_FILE_RENAMED_ONTO_THE_PATH -> List.of(fileMoved);
      case THE_FILE_RENAMED_INTO_A_NEW_PARENT -> List.of(parentAside, newParent, fileMoved);
      case A_HARD_LINK_AT_THE_PATH -> List.of(fileAside, fileLinked);
      case A_HARD_LINK_IN_A_NEW_PARENT -> List.of(parentAside, newParent, fileLinked);
      case A_SYMBOLIC_LINK_AT_THE_PATH -> List.of(fileAside, filePointedAt);
      case A_SYMBOLIC_LINK_IN_A_NEW_PARENT -> List.of(parentAside, newParent, filePointedAt);
      case A_SYMBOLIC_LINK_AS_THE_PARENT ->
          List.of(parentAside, new DirectCall(who + " replacement", SYMLINK, scene.other(), scene.kept()));
    };
  }
}
