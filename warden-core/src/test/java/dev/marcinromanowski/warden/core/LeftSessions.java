package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

record LeftSessions(LeftSessionSources sources, Set<String> idsBefore, Set<String> entriesBefore) {

  static LeftSessions now() throws IOException {
    return of(new InstalledHelperSessionSources());
  }

  static LeftSessions of(LeftSessionSources sources) throws IOException {
    return new LeftSessions(sources, sources.loadedIds(), sources.storeEntries());
  }

  void requireNothingLeft(boolean sweep) throws IOException {
    List<String> found = new ArrayList<>();
    if (sweep) {
      sources.sweep()
          .forEach(report -> found.add("the store sweep: " + report));
    }
    for (String id : sources.loadedIds()) {
      if (!idsBefore.contains(id)) {
        found.add("session " + id + " loaded, unloaded through the installed helper with " + sources.unload(id));
      }
    }
    for (String entry : sources.storeEntries()) {
      if (!entriesBefore.contains(entry)) {
        found.add("store entry " + entry + " left");
      }
    }
    assertThat(found)
        .isEmpty();
  }

  static void end(String sessionId) throws IOException {
    end(new InstalledHelperSessionSources(), sessionId);
  }

  static void end(LeftSessionSources sources, String sessionId) throws IOException {
    if (sources.storeEntries()
        .contains(sessionId)) {
      sources.endEntry(sessionId);
    }
    if (sources.loadedIds()
        .contains(sessionId)) {
      sources.unload(sessionId);
    }
  }

  static void unloadIfLoaded(String sessionId) throws IOException {
    InstalledHelperSessionSources installed = new InstalledHelperSessionSources();
    if (installed.loadedIds()
        .contains(sessionId)) {
      installed.unload(sessionId);
    }
  }
}
