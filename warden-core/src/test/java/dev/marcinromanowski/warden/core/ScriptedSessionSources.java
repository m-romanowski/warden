package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

final class ScriptedSessionSources implements LeftSessionSources {

  private final Set<String> loaded;
  private final Set<String> entries;
  private final List<String> reports = new ArrayList<>();
  private final List<String> unloaded = new ArrayList<>();
  private final List<String> ended = new ArrayList<>();
  private int sweeps;
  private String answer = "exit 0 warden-unload-decider: D1";

  ScriptedSessionSources(Set<String> loaded, Set<String> entries) {
    this.loaded = new TreeSet<>(loaded);
    this.entries = new TreeSet<>(entries);
  }

  void load(String sessionId) {
    loaded.add(sessionId);
  }

  void enter(String entry) {
    entries.add(entry);
  }

  void report(String line) {
    reports.add(line);
  }

  void answer(String given) {
    answer = given;
  }

  List<String> unloaded() {
    return List.copyOf(unloaded);
  }

  List<String> ended() {
    return List.copyOf(ended);
  }

  int sweeps() {
    return sweeps;
  }

  @Override
  public Set<String> loadedIds() {
    return new TreeSet<>(loaded);
  }

  @Override
  public Set<String> storeEntries() {
    return new TreeSet<>(entries);
  }

  @Override
  public List<String> sweep() {
    sweeps++;
    return List.copyOf(reports);
  }

  @Override
  public String unload(String sessionId) {
    unloaded.add(sessionId);
    loaded.remove(sessionId);
    return answer;
  }

  @Override
  public void endEntry(String sessionId) {
    ended.add(sessionId);
    entries.remove(sessionId);
  }
}
