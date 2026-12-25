package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Function;

enum DirectoryDeny {
  THE_EXACT_PATH(directory -> List.of(RulePath.literal(directory))),
  THE_TREE(directory -> List.of(RulePath.tree(directory))),
  BOTH(directory -> List.of(RulePath.literal(directory), RulePath.tree(directory)));

  private final Function<Path, List<RulePath>> targets;

  DirectoryDeny(Function<Path, List<RulePath>> targets) {
    this.targets = targets;
  }

  List<FilesystemRule> over(Path directory) {
    return targets.apply(directory)
        .stream()
        .map(target -> FilesystemRule.deny(target, "changed outside the sandbox alone", AccessKind.WRITE))
        .toList();
  }
}
