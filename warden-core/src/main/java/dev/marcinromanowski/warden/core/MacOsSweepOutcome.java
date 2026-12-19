package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;

final class MacOsSweepOutcome {

  private final Path root;
  private final Map<String, MacOsSessionPorts> unconfirmed = new LinkedHashMap<>();
  private final Map<String, Long> keepers = new LinkedHashMap<>();
  private final List<String> unread = new ArrayList<>();
  private final List<Path> disowned = new ArrayList<>();

  MacOsSweepOutcome(Path root) {
    this.root = root;
  }

  synchronized void unconfirmed(String session, Optional<MacOsSessionPorts> ports, long keeperPid) {
    ports.ifPresent(known -> {
      unconfirmed.put(session, known);
      keepers.put(session, keeperPid);
    });
  }

  synchronized void disowned(Path directory) {
    disowned.add(directory);
  }

  synchronized List<Path> disowned() {
    return List.copyOf(disowned);
  }

  void deleteDisowned(Consumer<String> lines) {
    deleteDisowned(lines, _ -> {});
  }

  void deleteDisowned(Consumer<String> lines, Consumer<Path> beforeEachDelete) {
    Throwable carried = null;
    for (Path reclaimed : disowned()) {
      try {
        SessionSocketDirectory.deleteAbandoned(reclaimed, beforeEachDelete);
      } catch (IOException | RuntimeException failure) {
        carried = reported(carried, lines, undeleted(reclaimed, failure));
      } catch (Error failure) {
        carried = reported(LaunchCleanup.carried(carried, failure), lines, undeleted(reclaimed, failure));
      }
    }
    LaunchCleanup.throwIfPresent(carried);
  }

  private static String undeleted(Path reclaimed, Throwable failure) {
    return "Cannot delete the directory of reclaimed macOS session " + reclaimed.getFileName() + ": " + failure;
  }

  private static Throwable reported(Throwable carried, Consumer<String> lines, String line) {
    try {
      lines.accept(line);
      return carried;
    } catch (RuntimeException | Error failed) {
      return LaunchCleanup.carried(carried, failed);
    }
  }

  synchronized void unread(String session, String why) {
    unread.add("could not read the ports of macOS session " + session + " in " + root + ": " + why);
  }

  synchronized void unlisted(Throwable failure) {
    unread.add("could not list the macOS session root " + root + ": " + failure);
  }

  synchronized Set<Integer> avoidedPorts() {
    Set<Integer> avoided = new TreeSet<>();
    unconfirmed.values()
        .forEach(ports -> avoided.add(ports.proxy()));
    return avoided;
  }

  synchronized void refuseHinted(Optional<Integer> controlPlane) {
    if (controlPlane.isEmpty()) {
      return;
    }
    int hinted = controlPlane.get();
    if (!unread.isEmpty()) {
      throw new SandboxEstablishmentException("warden refuses this launch with control-plane port " + hinted + ", because it "
          + unread.getFirst() + ", so it cannot tell which ports that session holds");
    }
    for (Map.Entry<String, MacOsSessionPorts> entry : unconfirmed.entrySet()) {
      if (entry.getValue()
          .reaches(hinted)) {
        throw new SandboxControlPlanePortHeldException(hinted, "macOS session " + entry.getKey() + ", whose end is unconfirmed",
            keepers.get(entry.getKey()));
      }
    }
  }
}
