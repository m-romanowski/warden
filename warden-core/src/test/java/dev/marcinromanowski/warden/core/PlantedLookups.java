package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;

final class PlantedLookups {

  static final List<String> NAMES = List.of("[", "test", "echo", "printf", "chdir", "export", "eval", "read", "shift", "unset", "exec",
      "target-shell", "payload-shell");
  static final List<String> NEVER_LOOKED_UP = List.of("target-shell", "payload-shell");
  static final String MARKS = "marks";
  static final String RAN = "payload-ran";
  static final List<String> CONTROL = List.of("/bin/sh", "-c",
      "[ 1 = 1 ]; test 1 = 1; echo > /dev/null; printf ''; chdir .; /usr/bin/touch \"$0\"");

  private static final String LABEL = "\"$(/usr/bin/cat /proc/self/attr/current 2>/dev/null)\"";

  private PlantedLookups() {
  }

  static String executables(Path root) throws IOException {
    Path directory = Files.createDirectories(root.resolve("pbin"));
    for (String name : NAMES) {
      String passOn = switch (name) {
        case "[" -> "exec /usr/bin/[ \"$@\"\n";
        case "test" -> "exec /usr/bin/test \"$@\"\n";
        default -> "exit 0\n";
      };
      plant(directory.resolve(name), "#!/usr/bin/dash\nPATH=/usr/bin:/bin\n" + mark(root, "planted", name) + passOn);
    }
    return directory + ":%builtin:/usr/bin:/bin";
  }

  static String sourced(Path root) throws IOException {
    Path directory = Files.createDirectories(root.resolve("fbin"));
    for (String name : NAMES) {
      plant(directory.resolve(name), mark(root, "sourced", name));
    }
    return directory + "%func:%builtin:/usr/bin:/bin";
  }

  static List<String> command(Path root) {
    List<String> command = new ArrayList<>(CONTROL);
    command.add(root.resolve(RAN)
        .toString());
    return command;
  }

  static List<String> marks(Path root) throws IOException {
    Path marks = root.resolve(MARKS);
    return Files.exists(marks) ? Files.readAllLines(marks) : List.of();
  }

  static boolean byThePayload(String mark) {
    String label = mark.substring(mark.indexOf(" label=") + " label=".length());
    return label.isEmpty() || label.contains("warden-sandbox-");
  }

  static String name(String mark) {
    String[] fields = mark.split(" ");
    return fields.length > 1 ? fields[1] : "";
  }

  private static String mark(Path root, String how, String name) {
    return "/usr/bin/printf '" + how + " %s label=%s\\n' '" + name + "' " + LABEL + " >> '" + root.resolve(MARKS) + "'\n";
  }

  private static void plant(Path file, String content) throws IOException {
    Files.writeString(file, content);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rwxr-xr-x"));
  }
}
