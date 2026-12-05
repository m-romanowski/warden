package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class TemporaryEntries implements AutoCloseable {

  private static final Path TEMPORARY = Path.of(System.getProperty("java.io.tmpdir"))
      .toAbsolutePath();

  private final Set<Path> before;
  private final String marker;
  private final Set<String> seen = ConcurrentHashMap.newKeySet();
  private final AtomicBoolean watching = new AtomicBoolean(true);
  private final Thread poller;

  private TemporaryEntries(String marker) {
    this.before = entries()
        .collect(Collectors.toSet());
    this.marker = marker;
    poller = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          while (watching.get()) {
            record();
          }
        });
  }

  static TemporaryEntries watchingFor(String marker) {
    return new TemporaryEntries(marker);
  }

  List<String> seen() {
    return seen.stream()
        .sorted()
        .toList();
  }

  private void record() {
    entries()
        .filter(entry -> !before.contains(entry))
        .filter(this::carriesTheMarker)
        .forEach(entry -> seen.add(String.valueOf(entry.getFileName())));
  }

  private boolean carriesTheMarker(Path entry) {
    try (Stream<Path> inside = Files.isDirectory(entry) ? Files.list(entry) : Stream.of(entry)) {
      return inside.anyMatch(this::holdsTheMarker);
    } catch (IOException | UncheckedIOException _) {
      return false;
    }
  }

  private boolean holdsTheMarker(Path file) {
    try {
      return Files.isRegularFile(file) && Files.readString(file)
          .contains(marker);
    } catch (IOException | UncheckedIOException _) {
      return false;
    }
  }

  private static Stream<Path> entries() {
    try (Stream<Path> listed = Files.list(TEMPORARY)) {
      return listed.toList()
          .stream();
    } catch (IOException | UncheckedIOException _) {
      return Stream.empty();
    }
  }

  @Override
  public void close() throws InterruptedException {
    watching.set(false);
    poller.join();
  }
}
