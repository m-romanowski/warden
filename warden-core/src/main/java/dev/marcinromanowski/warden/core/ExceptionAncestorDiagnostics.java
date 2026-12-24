package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class ExceptionAncestorDiagnostics {

  private static final int MAX_DIRECTORY_EVENTS = 16;
  private static final int MAX_EXCEPTIONS_NAMED = 8;

  private ExceptionAncestorDiagnostics() {
  }

  static List<String> of(
      SpellingExpansion expansion,
      Predicate<Path> hasHostContent,
      Predicate<Path> isPrivateDirectory,
      Predicate<Path> isLeftMissing
  ) {
    List<FilesystemRule> exceptions = expansion.all()
        .stream()
        .filter(rule -> rule.decision() == Decision.ALLOW_EXCEPTION)
        .toList();
    List<String> events = AncestorLock.of(expansion)
        .stream()
        .filter(AncestorLock::isAboveAnException)
        .map(lock -> eventFor(lock, hasHostContent, isPrivateDirectory, isLeftMissing, exceptions))
        .flatMap(Optional::stream)
        .toList();
    int omitted = events.size() - MAX_DIRECTORY_EVENTS;
    return omitted <= 0 ? events : Stream.concat(events.stream()
        .limit(MAX_DIRECTORY_EVENTS), Stream.of("Exception ancestor diagnostics omitted " + omitted + " additional directories."))
        .toList();
  }

  private static Optional<String> eventFor(
      AncestorLock lock,
      Predicate<Path> hasHostContent,
      Predicate<Path> isPrivateDirectory,
      Predicate<Path> isLeftMissing,
      List<FilesystemRule> exceptions
  ) {
    Path directory = lock.directory()
        .onlyPathNamed();
    boolean onTheHost = hasHostContent.test(directory);
    List<Path> below = lock.exceptionsBelow()
        .stream()
        .map(ExceptionAncestorDiagnostics::pathOf)
        .toList();
    String named = below.getFirst() + (below.size() > 1 ? " and " + (below.size() - 1) + " other exceptions" : "");
    if (isLeftMissing.test(directory)) {
      return isLeftMissing.test(directory.getParent()) ? Optional.empty() : lostBelow(directory, below);
    }
    if (onTheHost && Files.notExists(directory)) {
      return Optional.of("Exception " + named + " has a missing ancestor directory " + directory
          + ". Its ancestor lock prevents the payload from creating that directory."
          + (below.stream()
              .anyMatch(exception -> exception.startsWith(directory))
              ? " Create it outside this session before the exception can reach a file there."
              : " The exception is written under another name of the sandbox root and reaches nothing there."));
    }
    boolean isFile = onTheHost && !Files.isDirectory(directory);
    boolean losesSomething = (onTheHost || isPrivateDirectory.test(directory)) && exceptions.stream()
        .filter(exception -> directory.equals(pathOf(exception)))
        .map(FilesystemRule::accessKinds)
        .anyMatch(kinds -> isFile ? kinds.contains(AccessKind.WRITE) : !kinds.contains(AccessKind.EXTERNAL_DIRECTORY));
    if (!losesSomething) {
      return Optional.empty();
    }
    return Optional.of("Exception " + directory + (isFile
        ? " loses part of its grant, because its path is above exception " + named + ", whose lock refuses creating or replacing it and,"
            + " on Linux, writing it."
        : " cannot match, because the directory at its path is above exception " + named
            + " and an exception never reaches a directory."));
  }

  private static Optional<String> lostBelow(Path directory, List<Path> exceptions) {
    List<Path> lost = exceptions.stream()
        .filter(exception -> exception.startsWith(directory))
        .toList();
    String named = lost.stream()
        .limit(MAX_EXCEPTIONS_NAMED)
        .map(Path::toString)
        .collect(Collectors.joining(", ")) + (lost.size() > MAX_EXCEPTIONS_NAMED
        ? " and " + (lost.size() - MAX_EXCEPTIONS_NAMED) + " other exceptions" : "");
    return lost.isEmpty() ? Optional.empty() : Optional.of("Nothing can be created at or below " + directory
        + " inside the sandbox, so these exceptions reach no file: " + named + ". It is the payload's start directory or HOME and does"
        + " not exist there. Bind it, or start the payload in a directory that exists there.");
  }

  private static Path pathOf(FilesystemRule exception) {
    return exception.target()
        .onlyPathNamed();
  }
}
