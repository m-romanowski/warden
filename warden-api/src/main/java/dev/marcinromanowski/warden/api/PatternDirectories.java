package dev.marcinromanowski.warden.api;

/** What a deny does with the directories that its pattern names above the files it covers. */
public enum PatternDirectories {
  /**
   * No directory of such a name can be moved or removed at any depth, and on Linux none can be made,
   * so a covered file cannot leave the rule with its directory.
   */
  HELD,
  /**
   * Directories of such a name can be made, moved and removed, so a covered file can be moved out of
   * the rule with its directory and then changed, and the payload's own directory can take a free
   * name: name the places that matter by their exact paths in a rule beside this one.
   */
  MOVABLE
}
