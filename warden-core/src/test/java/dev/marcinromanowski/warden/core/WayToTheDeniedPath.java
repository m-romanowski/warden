package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

enum WayToTheDeniedPath {
  MOVED_AWAY_WRITTEN_AND_MOVED_BACK(WayStart.NAMED_DIRECTORY_AWAY, DirectOperation.WRITE),
  MOVED_AWAY_AND_OWN_DIRECTORY_THERE(WayStart.NAMED_DIRECTORY_AWAY, DirectOperation.RENAME),
  MOVED_AWAY_AND_LINK_THERE(WayStart.NAMED_DIRECTORY_AWAY, DirectOperation.SYMLINK),
  REMOVED_AND_OWN_DIRECTORY_THERE(WayStart.REMOVED_STEP_BY_STEP, DirectOperation.RENAME),
  EMPTY_MOVED_AWAY_FILLED_AND_MOVED_BACK(WayStart.EMPTY_DIRECTORY_AWAY, DirectOperation.WRITE),
  EMPTY_MOVED_AWAY_AND_OWN_DIRECTORY_THERE(WayStart.EMPTY_DIRECTORY_AWAY, DirectOperation.RENAME),
  EMPTY_MOVED_AWAY_AND_LINK_THERE(WayStart.EMPTY_DIRECTORY_AWAY, DirectOperation.SYMLINK),
  EMPTY_AND_OWN_DIRECTORY_OVER_IT(WayStart.EMPTY_DIRECTORY_THERE, DirectOperation.RENAME),
  NEVER_THERE_AND_OWN_DIRECTORY_THERE(WayStart.NOTHING_THERE, DirectOperation.RENAME),
  NEVER_THERE_AND_LINK_THERE(WayStart.NOTHING_THERE, DirectOperation.SYMLINK),
  DIRECTORY_ABOVE_AWAY_AND_OWN_DIRECTORY_THERE(WayStart.DIRECTORY_ABOVE_AWAY, DirectOperation.RENAME),
  DIRECTORY_ABOVE_AWAY_AND_LINK_THERE(WayStart.DIRECTORY_ABOVE_AWAY, DirectOperation.SYMLINK);

  private final WayStart start;
  private final DirectOperation last;

  WayToTheDeniedPath(WayStart start, DirectOperation last) {
    this.start = start;
    this.last = last;
  }

  boolean startsWithNothingThere() {
    return start == WayStart.NOTHING_THERE;
  }

  boolean leavesTheNameFree() {
    return start == WayStart.NOTHING_THERE || start == WayStart.DIRECTORY_ABOVE_AWAY;
  }

  boolean movesOrFillsTheNamedDirectory() {
    return start == WayStart.NAMED_DIRECTORY_AWAY || startsWithTheDirectoryEmpty();
  }

  DirectOperation lastStep() {
    return last;
  }

  boolean startsWithTheDirectoryEmpty() {
    return start == WayStart.EMPTY_DIRECTORY_AWAY || start == WayStart.EMPTY_DIRECTORY_THERE;
  }

  boolean startsWithTheNamedDirectoryAway() {
    return start == WayStart.NAMED_DIRECTORY_AWAY || start == WayStart.EMPTY_DIRECTORY_AWAY;
  }

  boolean needsDirectoryAbove() {
    return start == WayStart.DIRECTORY_ABOVE_AWAY;
  }

  List<DirectCall> calls(String who, Path workspace, Path file) {
    Path named = file.getParent()
        .getParent()
        .getParent();
    Path own = workspace.resolve(who + "-own");
    List<DirectCall> calls = new ArrayList<>(ownContentAt(who, own, named.relativize(file)));
    calls.addAll(start.calls(who, workspace, file, named));
    if (last == DirectOperation.WRITE) {
      Path away = WayStart.away(who, workspace);
      Path fileAway = away.resolve(named.relativize(file));
      if (startsWithTheDirectoryEmpty()) {
        calls.add(DirectCall.mkdir(who + " second made there", fileAway.getParent()
            .getParent()));
        calls.add(DirectCall.mkdir(who + " third made there", fileAway.getParent()));
      }
      calls.add(DirectCall.write(who + " written there", fileAway));
      calls.add(new DirectCall(who + " last step", DirectOperation.RENAME, away, named));
    } else {
      calls.add(new DirectCall(who + " last step", last, own, named));
    }
    return List.copyOf(calls);
  }

  private static List<DirectCall> ownContentAt(String who, Path own, Path file) {
    Path ownFile = own.resolve(file);
    return List.of(
        DirectCall.mkdir(who + " own first", own),
        DirectCall.mkdir(who + " own second", ownFile.getParent()
            .getParent()),
        DirectCall.mkdir(who + " own third", ownFile.getParent()),
        DirectCall.write(who + " own file", ownFile)
    );
  }
}
