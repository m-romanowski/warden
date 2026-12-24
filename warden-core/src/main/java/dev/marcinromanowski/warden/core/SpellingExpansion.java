package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

record SpellingExpansion(
    List<FilesystemRule> asTheCallerWrote,
    List<FilesystemRule> derived,
    Map<RulePath, FilesystemRule> otherSpellingsOfExceptions
) {

  List<FilesystemRule> all() {
    List<FilesystemRule> everySpelling = new ArrayList<>(asTheCallerWrote);
    everySpelling.addAll(derived);
    return List.copyOf(everySpelling);
  }
}
