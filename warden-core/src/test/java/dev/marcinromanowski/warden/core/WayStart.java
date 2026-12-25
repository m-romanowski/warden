package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.List;

enum WayStart {
  NOTHING_THERE,
  EMPTY_DIRECTORY_THERE,
  NAMED_DIRECTORY_AWAY,
  EMPTY_DIRECTORY_AWAY,
  REMOVED_STEP_BY_STEP,
  DIRECTORY_ABOVE_AWAY;

  static Path away(String who, Path workspace) {
    return workspace.resolve(who + "-away");
  }

  List<DirectCall> calls(String who, Path workspace, Path file, Path named) {
    return switch (this) {
      case NOTHING_THERE, EMPTY_DIRECTORY_THERE -> List.of();
      case NAMED_DIRECTORY_AWAY, EMPTY_DIRECTORY_AWAY -> List.of(
          new DirectCall(who + " away", DirectOperation.RENAME, named, away(who, workspace))
      );
      case REMOVED_STEP_BY_STEP -> List.of(
          new DirectCall(who + " file removed", DirectOperation.UNLINK, file, file),
          removed(who + " third removed", file.getParent()),
          removed(who + " second removed", file.getParent()
              .getParent()),
          removed(who + " first removed", named)
      );
      case DIRECTORY_ABOVE_AWAY -> List.of(
          new DirectCall(who + " away", DirectOperation.RENAME, named.getParent(), away(who, workspace)),
          DirectCall.mkdir(who + " above made new", named.getParent())
      );
    };
  }

  private static DirectCall removed(String label, Path directory) {
    return new DirectCall(label, DirectOperation.RMDIR, directory, directory);
  }
}
