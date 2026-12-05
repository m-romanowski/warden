package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

record RuntimeProbe(
    String name,
    String executable,
    List<FilesystemRule> grants,
    Function<Path, List<String>> commandFactory,
    boolean java
) {

  List<String> command(Path workspace) {
    return commandFactory.apply(workspace);
  }

  Map<String, String> environment(Path temp) {
    if (java) {
      return Map.of("TMPDIR", temp.toString(), "JAVA_TOOL_OPTIONS", "-Djava.io.tmpdir=" + temp);
    }
    return Map.of("TMPDIR", temp.toString());
  }
}
