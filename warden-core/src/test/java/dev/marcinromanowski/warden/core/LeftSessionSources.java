package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.util.List;
import java.util.Set;

interface LeftSessionSources {

  Set<String> loadedIds() throws IOException;

  Set<String> storeEntries() throws IOException;

  List<String> sweep();

  String unload(String sessionId) throws IOException;

  void endEntry(String sessionId) throws IOException;
}
