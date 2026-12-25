package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

enum FoldedDeny {
  THE_NAME_ITSELF_AND_WHAT_IS_BELOW("policy"),
  DIRECTORY_IN_ANOTHER("inner/policy"),
  EXACT_PATH("policy");

  private final String below;

  FoldedDeny(String below) {
    this.below = below;
  }

  Path fileIn(Path place, String name) {
    return place.resolve(name)
        .resolve(below);
  }

  boolean holdsTheNameWhereItIsFree() {
    return this != DIRECTORY_IN_ANOTHER;
  }

  List<FilesystemRule> over(String name, List<Path> places) {
    String quoted = RulePath.quote(name);
    Stream<RulePath> targets = switch (this) {
      case THE_NAME_ITSELF_AND_WHAT_IS_BELOW -> Stream.of(RulePath.glob("**/" + quoted), RulePath.glob("**/" + quoted + "/**"));
      case DIRECTORY_IN_ANOTHER -> Stream.of(RulePath.glob("**/" + quoted + "/inner/**"));
      case EXACT_PATH -> places.stream()
          .map(place -> RulePath.literal(fileIn(place, name)));
    };
    return targets.map(target -> FilesystemRule.deny(target, "changed outside the sandbox alone", AccessKind.WRITE))
        .toList();
  }
}
