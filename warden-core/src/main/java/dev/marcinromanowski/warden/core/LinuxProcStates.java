package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

final class LinuxProcStates {
  private LinuxProcStates() {}

  static LinuxProcState read(long pid) {
    try {
      LinuxProcState state = LinuxProcState.parse(Files.readString(Path.of("/proc", Long.toString(pid), "stat")));
      if (state.pid() != pid) {
        throw new IllegalStateException("Proc state does not match the requested process");
      }
      return state;
    } catch (NoSuchFileException ignored) {
      return null;
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot observe terminal process state", failure);
    }
  }

  static List<LinuxProcState> snapshot() {
    List<LinuxProcState> result = new ArrayList<>();
    try (var entries = Files.list(Path.of("/proc"))) {
      for (Path entry : entries.toList()) {
        String name = entry.getFileName()
            .toString();
        if (!name.chars()
            .allMatch(Character::isDigit)) {
          continue;
        }
        LinuxProcState state = read(Long.parseLong(name));
        if (state != null) {
          result.add(state);
        }
      }
      return List.copyOf(result);
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot list terminal process states", failure);
    }
  }
}
