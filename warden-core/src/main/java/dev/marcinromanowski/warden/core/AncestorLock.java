package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PatternDirectories;
import dev.marcinromanowski.warden.api.RulePath;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

record AncestorLock(RulePath directory, List<FilesystemRule> pinnedBy) {

  static List<AncestorLock> of(SpellingExpansion expansion) {
    Map<RulePath, List<FilesystemRule>> pinned = new LinkedHashMap<>();
    expansion.all()
        .forEach(rule -> pin(pinned, rule.target(), rule));
    expansion.otherSpellingsOfExceptions()
        .forEach((spelling, exception) -> pin(pinned, spelling, exception));
    return pinned.entrySet()
        .stream()
        .map(entry -> new AncestorLock(entry.getKey(), List.copyOf(entry.getValue())))
        .toList();
  }

  private static void pin(Map<RulePath, List<FilesystemRule>> pinned, RulePath spelling, FilesystemRule rule) {
    if (rule.decision() == Decision.ALLOW) {
      return;
    }
    boolean movable = rule.patternDirectories() == PatternDirectories.MOVABLE;
    for (RulePath directory : spelling.pinnedAncestorDirectories()) {
      if (movable && !directory.namesOneExactPath()) {
        continue;
      }
      pinned.computeIfAbsent(directory, _ -> new ArrayList<>())
          .add(rule);
    }
  }

  List<FilesystemRule> exceptionsBelow() {
    return pinnedBy.stream()
        .filter(rule -> rule.decision() == Decision.ALLOW_EXCEPTION)
        .distinct()
        .toList();
  }

  boolean isAboveAnException() {
    return pinnedBy.stream()
        .anyMatch(rule -> rule.decision() == Decision.ALLOW_EXCEPTION);
  }

  FilesystemRule refusal() {
    FilesystemRule first = pinnedBy.getFirst();
    return first.decision()
        .foldsIntoDeny() ? first : new FilesystemRule(directory, first.accessKinds(), Decision.DENY, first.reason());
  }
}
