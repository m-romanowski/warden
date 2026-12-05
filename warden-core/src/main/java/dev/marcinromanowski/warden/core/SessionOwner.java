package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;

record SessionOwner(long pid, String start) {

  private static final String UNKNOWN_START = "unknown";
  private static final int STATE_AFTER_THE_NAME = 0;
  private static final int START_AFTER_THE_NAME = 19;

  static SessionOwner ofThisJvm(Path proc) {
    long pid = ProcessHandle.current()
        .pid();
    return new SessionOwner(pid, afterTheName(proc, pid)
        .filter(fields -> fields.length > START_AFTER_THE_NAME)
        .map(fields -> fields[START_AFTER_THE_NAME])
        .orElse(UNKNOWN_START));
  }

  static Optional<SessionOwner> readFrom(Path file) throws IOException {
    String record;
    try {
      record = Files.readString(file);
    } catch (NoSuchFileException _) {
      return Optional.empty();
    }
    String[] fields = record.split(" ");
    try {
      if (fields.length == 2) {
        return Optional.of(new SessionOwner(Long.parseLong(fields[0]), fields[1]));
      }
    } catch (NumberFormatException _) {
      throw unreadable(file, record);
    }
    throw unreadable(file, record);
  }

  private static IOException unreadable(Path file, String record) {
    return new IOException("Owner record " + file + " does not name a process: " + record);
  }

  void writeTo(Path file) throws IOException {
    Path written = Files.createTempFile(file.getParent(), file.getFileName() + ".", ".tmp",
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    try {
      Files.writeString(written, pid + " " + start);
      Files.move(written, file, StandardCopyOption.ATOMIC_MOVE);
    } finally {
      Files.deleteIfExists(written);
    }
  }

  boolean isAlive(Path proc) {
    return afterTheName(proc, pid)
        .map(fields -> !isDead(fields))
        .orElseGet(() -> ProcessHandle.of(pid)
            .isPresent());
  }

  private boolean isDead(String[] fields) {
    String state = fields[STATE_AFTER_THE_NAME];
    if ("Z".equals(state) || "X".equals(state)) {
      return true;
    }
    return !UNKNOWN_START.equals(start) && fields.length > START_AFTER_THE_NAME && !start.equals(fields[START_AFTER_THE_NAME]);
  }

  private static Optional<String[]> afterTheName(Path proc, long pid) {
    try {
      String stat = Files.readString(proc.resolve(String.valueOf(pid))
          .resolve("stat"), StandardCharsets.ISO_8859_1);
      return Optional.of(stat.substring(stat.lastIndexOf(')') + 2)
          .trim()
          .split(" "));
    } catch (IOException | IndexOutOfBoundsException _) {
      return Optional.empty();
    }
  }
}
