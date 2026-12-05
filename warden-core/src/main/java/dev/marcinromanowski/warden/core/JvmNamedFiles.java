package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.BasicFileAttributeView;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class JvmNamedFiles {

  private static final int RANDOM_BYTES = 16;
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final String NUMBER = "(\\d{1,19})";
  private static final String RANDOM_HEX = "[0-9a-f]{" + 2 * RANDOM_BYTES + "}";

  private final long pid;
  private final Optional<Long> started;
  private final Supplier<String> unique;

  JvmNamedFiles(long pid, Optional<Long> started, Supplier<String> unique) {
    this.pid = pid;
    this.started = Preconditions.nonNull(started, "started");
    this.unique = Preconditions.nonNull(unique, "unique");
  }

  static JvmNamedFiles ofThisJvm() {
    return ofThisJvm(JvmNamedFiles::randomHex);
  }

  static JvmNamedFiles ofThisJvm(Supplier<String> unique) {
    ProcessHandle current = ProcessHandle.current();
    return new JvmNamedFiles(current.pid(), startOf(current), unique);
  }

  Path named(String prefix, String suffix, String what) {
    long start = started.orElseThrow(() -> new SandboxEstablishmentException("warden names " + what + " by its JVM's pid and start,"
        + " and the start of this JVM cannot be read, so another JVM could take the file for one whose JVM is gone. Nothing was"
        + " started"));
    return Path.of(prefix + pid + "-" + start + "-" + unique.get() + suffix);
  }

  static void sweepGone(SecureDirectoryStream<Path> place, String prefix, String suffix) {
    Pattern ours = Pattern.compile(Pattern.quote(prefix) + NUMBER + "-" + NUMBER + "-" + RANDOM_HEX + Pattern.quote(suffix));
    for (Path name : listed(place)) {
      Matcher matched = ours.matcher(name.toString());
      if (matched.matches() && ofGoneJvm(matched) && regularFile(place, name)) {
        removeReportingFailure(place, name);
      }
    }
  }

  static Optional<IOException> removeReportingFailure(SecureDirectoryStream<Path> place, Path name) {
    try {
      place.deleteFile(name);
      return Optional.empty();
    } catch (NoSuchFileException removedByAnother) {
      return Optional.empty();
    } catch (IOException failed) {
      return Optional.of(failed);
    }
  }

  private static List<Path> listed(SecureDirectoryStream<Path> place) {
    List<Path> names = new ArrayList<>();
    Iterator<Path> entries = place.iterator();
    while (hasNextListed(entries)) {
      names.add(entries.next()
          .getFileName());
    }
    return names;
  }

  private static boolean hasNextListed(Iterator<Path> entries) {
    try {
      return entries.hasNext();
    } catch (DirectoryIteratorException listingStopped) {
      return false;
    }
  }

  private static boolean ofGoneJvm(Matcher matched) {
    long goneOrLive;
    long startedAt;
    try {
      goneOrLive = Long.parseLong(matched.group(1));
      startedAt = Long.parseLong(matched.group(2));
    } catch (NumberFormatException notWardens) {
      return false;
    }
    return ProcessHandle.of(goneOrLive)
        .flatMap(JvmNamedFiles::startOf)
        .filter(start -> start == startedAt)
        .isEmpty();
  }

  private static boolean regularFile(SecureDirectoryStream<Path> place, Path name) {
    try {
      return place.getFileAttributeView(name, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
          .readAttributes()
          .isRegularFile();
    } catch (IOException unreadable) {
      return false;
    }
  }

  private static Optional<Long> startOf(ProcessHandle process) {
    return process.info()
        .startInstant()
        .map(Instant::toEpochMilli);
  }

  private static String randomHex() {
    byte[] bytes = new byte[RANDOM_BYTES];
    RANDOM.nextBytes(bytes);
    return HexFormat.of()
        .formatHex(bytes);
  }
}
