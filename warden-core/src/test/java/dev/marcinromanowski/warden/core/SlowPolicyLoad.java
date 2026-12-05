package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.util.List;
import java.util.stream.IntStream;

final class SlowPolicyLoad {

  private static final String SHAPE = "**/*s{i}*x*y*";
  private static final int DENIES = 3200;

  private SlowPolicyLoad() {
  }

  static List<FilesystemRule> denies() {
    return IntStream.range(0, DENIES)
        .mapToObj(deny -> FilesystemRule.deny(RulePath.glob(SHAPE.replace("{i}", String.valueOf(deny))), "a load slower than the floor",
            AccessKind.READ, AccessKind.WRITE))
        .toList();
  }
}
