package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.util.ArrayList;
import java.util.List;

record SpellingExpansion(List<FilesystemRule> asTheCallerWrote, List<FilesystemRule> derived) {

  List<FilesystemRule> all() {
    List<FilesystemRule> everySpelling = new ArrayList<>(asTheCallerWrote);
    everySpelling.addAll(derived);
    return List.copyOf(everySpelling);
  }
}
