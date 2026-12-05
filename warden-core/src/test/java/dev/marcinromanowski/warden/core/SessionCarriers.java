package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

final class SessionCarriers {

  private SessionCarriers() {
  }

  static List<Long> of(AppArmorSessionProfileNames names) throws IOException {
    List<Long> carriers = new ArrayList<>();
    try (Stream<Path> entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        String name = entry.getFileName()
            .toString();
        if (name.matches("[0-9]+") && names.carriedBy(labelOf(Long.parseLong(name)))) {
          carriers.add(Long.parseLong(name));
        }
      }
    }
    return carriers;
  }

  static String labelOf(long pid) {
    return new String(readOrEmpty(Path.of("/proc", String.valueOf(pid), "attr", "current")), StandardCharsets.UTF_8)
        .strip();
  }

  static String exeOf(long pid) {
    try {
      return Files.readSymbolicLink(Path.of("/proc", String.valueOf(pid), "exe"))
          .toString();
    } catch (IOException gone) {
      return "";
    }
  }

  static List<String> descriptorsOf(long pid) {
    List<String> descriptors = new ArrayList<>();
    try (Stream<Path> entries = Files.list(Path.of("/proc", String.valueOf(pid), "fd"))) {
      for (Path entry : entries.toList()) {
        descriptors.add(linkOf(entry));
      }
    } catch (IOException gone) {
      return List.of();
    }
    return descriptors;
  }

  static Map<String, String> environmentOf(long pid) {
    Map<String, String> environment = new TreeMap<>();
    byte[] block = readOrEmpty(Path.of("/proc", String.valueOf(pid), "environ"));
    for (String entry : new String(block, StandardCharsets.ISO_8859_1)
        .split("\0")) {
      int equals = entry.indexOf('=');
      if (equals > 0) {
        environment.putIfAbsent(entry.substring(0, equals), entry.substring(equals + 1));
      }
    }
    return environment;
  }

  static List<String> holding(AppArmorSessionProfileNames names, Path sessionDirectory, byte[] wanted) throws IOException {
    List<String> found = new ArrayList<>();
    for (long pid : of(names)) {
      if (contains(readOrEmpty(Path.of("/proc", String.valueOf(pid), "cmdline")), wanted)) {
        found.add("cmdline of " + exeOf(pid)
            .replace(names.sessionId(), "ID"));
      }
    }
    try (Stream<Path> files = Files.walk(sessionDirectory)) {
      for (Path file : files.filter(Files::isRegularFile)
          .toList()) {
        if (contains(readOrEmpty(file), wanted)) {
          found.add("file " + file.getFileName());
        }
      }
    }
    return found;
  }

  static boolean contains(byte[] content, byte[] wanted) {
    for (int start = 0; start + wanted.length <= content.length; start++) {
      if (Arrays.equals(content, start, start + wanted.length, wanted, 0, wanted.length)) {
        return true;
      }
    }
    return false;
  }

  static byte[] readOrEmpty(Path file) {
    try {
      return Files.readAllBytes(file);
    } catch (IOException unreadable) {
      return new byte[0];
    }
  }

  static String linkOf(Path entry) {
    try {
      return Files.readSymbolicLink(entry)
          .toString();
    } catch (IOException gone) {
      return "gone";
    }
  }
}
