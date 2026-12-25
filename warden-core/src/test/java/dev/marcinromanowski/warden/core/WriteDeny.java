package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

enum WriteDeny {
  ONE_DIRECTORY("**/locked/**", EnumSet.noneOf(RenamedThing.class), Optional.of(RenamedThing.THE_FIRST_DIRECTORY_NAMED)),
  DIRECTORY_IN_ANOTHER("**/locked/inner/**", EnumSet.of(RenamedThing.THE_FIRST_DIRECTORY_NAMED),
      Optional.of(RenamedThing.THE_DIRECTORY_ABOVE_THAT)),
  SEVERAL_DIRECTORIES("**/locked/inner/deep/**",
      EnumSet.of(RenamedThing.THE_FIRST_DIRECTORY_NAMED, RenamedThing.THE_DIRECTORY_ABOVE_THAT),
      Optional.of(RenamedThing.THE_DIRECTORY_IT_LIES_IN)),
  NAME_WITH_WILDCARD("**/lock*/inner/**", EnumSet.of(RenamedThing.THE_FIRST_DIRECTORY_NAMED),
      Optional.of(RenamedThing.THE_DIRECTORY_ABOVE_THAT)),
  ANY_NAME_IN_THE_MIDDLE("**/locked/*/deep/policy.rules",
      EnumSet.of(RenamedThing.THE_FIRST_DIRECTORY_NAMED, RenamedThing.THE_DIRECTORY_ABOVE_THAT, RenamedThing.THE_DIRECTORY_IT_LIES_IN),
      Optional.empty()),
  THE_NAME_ITSELF_AND_WHAT_IS_BELOW(_ -> List.of(RulePath.glob("**/locked"), RulePath.glob("**/locked/**")),
      EnumSet.noneOf(RenamedThing.class), Optional.empty(), EnumSet.of(RenamedThing.THE_DIRECTORY_ABOVE_ALL_NAMED)),
  FILE_NAME(_ -> List.of(RulePath.glob("**/*.rules")), EnumSet.noneOf(RenamedThing.class), Optional.empty(),
      EnumSet.complementOf(EnumSet.of(RenamedThing.THE_FILE))),
  EXACT_PATH(file -> List.of(RulePath.literal(file)), EnumSet.noneOf(RenamedThing.class), Optional.empty(),
      EnumSet.noneOf(RenamedThing.class));

  static final String FILE = "app/locked/inner/deep/policy.rules";

  private final Function<Path, List<RulePath>> targets;
  private final Set<RenamedThing> namedAbove;
  private final Optional<RenamedThing> directoryCovered;
  private final Set<RenamedThing> takingTheRuleAlong;

  WriteDeny(String pattern, Set<RenamedThing> namedAbove, Optional<RenamedThing> directoryCovered) {
    this(_ -> List.of(RulePath.glob(pattern)), namedAbove, directoryCovered, EnumSet.of(RenamedThing.THE_DIRECTORY_ABOVE_ALL_NAMED));
  }

  WriteDeny(
      Function<Path, List<RulePath>> targets,
      Set<RenamedThing> namedAbove,
      Optional<RenamedThing> directoryCovered,
      Set<RenamedThing> takingTheRuleAlong
  ) {
    this.targets = targets;
    this.namedAbove = namedAbove;
    this.directoryCovered = directoryCovered;
    this.takingTheRuleAlong = takingTheRuleAlong;
  }

  List<RulePath> targets(Path file) {
    return targets.apply(file);
  }

  boolean namesDirectoryAboveWhatItCovers() {
    return !namedAbove.isEmpty();
  }

  boolean namesAbove(RenamedThing directory) {
    return namedAbove.contains(directory);
  }

  boolean coversTheContentsOf(RenamedThing directory) {
    return directoryCovered.filter(directory::equals)
        .isPresent();
  }

  boolean coversTheFileAfterTheMoveOf(RenamedThing thing) {
    return takingTheRuleAlong.contains(thing);
  }
}
