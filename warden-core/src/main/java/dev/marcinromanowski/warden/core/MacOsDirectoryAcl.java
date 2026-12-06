package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.regex.Pattern;

final class MacOsDirectoryAcl implements DirectoryAcl {

  private static final Pattern ENTRY = Pattern.compile("(?m)^\\h*\\d+:.*$");

  private final Function<List<String>, String> command;

  MacOsDirectoryAcl() {
    this(MacOsSystemCommand::output);
  }

  MacOsDirectoryAcl(Function<List<String>, String> command) {
    this.command = command;
  }

  @Override
  public boolean hasEntries(Path directory) {
    return ENTRY.matcher(command.apply(List.of("/bin/ls", "-ldneB", directory.toString())))
        .find();
  }

  @Override
  public boolean hasEntries(List<Path> paths) {
    if (paths.isEmpty()) {
      return false;
    }
    List<String> arguments = new ArrayList<>(List.of("/bin/ls", "-ldneB"));
    paths.stream()
        .map(Path::toString)
        .forEach(arguments::add);
    return ENTRY.matcher(command.apply(arguments))
        .find();
  }

  @Override
  public void removeInherited(Path directory) {
    command.apply(List.of("/bin/chmod", "-N", directory.toString()));
  }
}
