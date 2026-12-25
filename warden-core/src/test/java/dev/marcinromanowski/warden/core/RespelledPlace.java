package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

enum RespelledPlace {
  DENIED_DIRECTORY("policy"),
  DIRECTORY_ABOVE_THE_DENIED_ONE("inner/policy"),
  DENIED_FILE(""),
  NAME_DENIED_ANYWHERE("policy");

  private final String below;

  RespelledPlace(String below) {
    this.below = below;
  }

  Path fileAt(Path respelled) {
    return below.isEmpty() ? respelled : respelled.resolve(below);
  }

  List<FilesystemRule> over(Path respelled) {
    String name = RulePath.quote(respelled.getFileName()
        .toString());
    Stream<RulePath> targets = switch (this) {
      case DENIED_DIRECTORY -> Stream.of(RulePath.literal(respelled), RulePath.tree(respelled));
      case DIRECTORY_ABOVE_THE_DENIED_ONE -> Stream.of(RulePath.literal(respelled.resolve("inner")),
          RulePath.tree(respelled.resolve("inner")));
      case DENIED_FILE -> Stream.of(RulePath.literal(respelled));
      case NAME_DENIED_ANYWHERE -> Stream.of(RulePath.glob("**/" + name), RulePath.glob("**/" + name + "/**"));
    };
    return targets.map(target -> FilesystemRule.deny(target, "changed outside the sandbox alone", AccessKind.WRITE))
        .toList();
  }
}
