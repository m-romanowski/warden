package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("TestProcesses search: JDK_execvpe and execve_with_shell_fallback in childproc.c, parentPathv from"
    + " effectivePathv in ProcessImpl_md.c, src/java.base/unix/native/libjava of Corretto 25.0.2 at c6cc7d95c5cc")
class TestProcessesSearchTest {

  private static final String NAME = "warden-test-search-tool";
  private static final int PATH_LIMIT = System.getProperty("os.name")
      .startsWith("Mac") ? 1024 : 4096;
  private static final boolean MAC = System.getProperty("os.name")
      .startsWith("Mac");
  private static final int NAME_TOO_LONG = MAC ? 63 : 36;
  private static final String LONG_ENTRY = "/" + "x".repeat(PATH_LIMIT + 50);

  static Stream<Arguments> spellings() {
    return Stream.of(
        Arguments.of("leading empty entry", "CWD", Optional.of(":/usr/bin:/bin")),
        Arguments.of("trailing empty entry", "CWD", Optional.of("/usr/bin:/bin:")),
        Arguments.of("middle empty entry", "CWD", Optional.of("/usr/bin::/bin")),
        Arguments.of("dot", "CWD", Optional.of(".:/usr/bin")),
        Arguments.of("dot slash", "CWD", Optional.of("./:/usr/bin")),
        Arguments.of("dot double slash", "CWD", Optional.of(".//:/usr/bin")),
        Arguments.of("empty PATH", "CWD", Optional.of("")),
        Arguments.of("PATH unset", "CWD", Optional.empty()),
        Arguments.of("relative", "REL", Optional.of("rel:/usr/bin")),
        Arguments.of("relative slash", "REL", Optional.of("rel/:/usr/bin")),
        Arguments.of("relative double slash", "REL", Optional.of("rel//:/usr/bin")),
        Arguments.of("relative dot", "REL", Optional.of("./rel/.:/usr/bin")),
        Arguments.of("relative dot dot", "REL", Optional.of("rel/../rel:/usr/bin")),
        Arguments.of("absolute", "ABS", Optional.of("ABS:/usr/bin")),
        Arguments.of("absolute slash", "ABS", Optional.of("ABS/:/usr/bin")),
        Arguments.of("absolute leading double slash", "ABS", Optional.of("/ABS:/usr/bin"))
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("spellings")
  void bareScriptSeesTheSameDollarZeroAsThePlainStart(String name, String where, Optional<String> searchPath,
      @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path directory = switch (where) {
      case "CWD" -> scratch;
      case "REL" -> Files.createDirectories(scratch.resolve("rel"));
      default -> Files.createDirectories(scratch.resolve("abs"));
    };
    printingItsDollarZero(directory.resolve(NAME));

    String outcome = searchedThrough(searchPath.map(path -> path.replace("ABS", scratch.resolve("abs")
        .toString())), scratch, NAME);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .startsWith("ran ");
  }

  @Test
  void bareNameInTheWorkingDirectoryWithoutPathRunsOnlyFromStartThatHandsAnEnvironmentAsThePlainStartsDo(
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    printingItsDollarZero(scratch.resolve(NAME));

    List<String> outcomes = probed(Optional.empty(), scratch, NAME);

    assertThat(outcomes.stream()
        .map(TestProcessesSearchTest::wrappedOf)
        .toList())
        .isEqualTo(outcomes.stream()
            .map(TestProcessesSearchTest::plainOf)
            .toList())
        .satisfiesExactly(handed -> assertThat(handed)
            .startsWith("ran "), inherited -> assertThat(inherited)
            .startsWith("refused "));
  }

  @ParameterizedTest(name = "joined spelling {0} byte under the limit")
  @ValueSource(ints = {1, 2})
  void bareNameOnEntryWhoseJoinedSpellingEndsJustUnderThePathLimitGetsWhatThePlainStartGets(int under,
      @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path entry = directoryOfLength(scratch, PATH_LIMIT - under - 1 - NAME.length());
    printingItsDollarZero(entry.resolve(NAME));

    String outcome = searchedThrough(Optional.of(entry.toString()), scratch, NAME);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .startsWith(under == 1 ? "refused " : "ran ");
  }

  @ParameterizedTest(name = "entry and name {0} byte under the limit")
  @ValueSource(ints = {0, 1})
  void bareNameOnEntryEndingInSlashIsSkippedByTheEntrysOwnLengthAsThePlainStartSkipsIt(int under,
      @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path entry = directoryOfLength(scratch, PATH_LIMIT - under - 3 - NAME.length());
    printingItsDollarZero(entry.resolve(NAME));

    String outcome = searchedThrough(Optional.of(entry + "/"), scratch, NAME);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .startsWith(under == 0 ? "refused " : "ran ");
  }

  @Test
  void bareNameFoundBySearchReceivesItsNameAsArgumentZeroAsThePlainStartGivesIt(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path bin = Files.createDirectories(scratch.resolve("bin"));
    Path probe = ServiceRoutes.compile(scratch, "argument-zero", "#include <stdio.h>\nint main(int count, char **arguments) {\n"
        + "  printf(\"%s\", arguments[0]);\n  return 0;\n}\n");
    Files.move(probe, bin.resolve(NAME));

    String outcome = searchedThrough(Optional.of(bin.toString()), scratch, NAME);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .isEqualTo("ran " + NAME);
  }

  static Stream<Arguments> firstMatchShapes() {
    return Stream.of(
        Arguments.of("script whose interpreter is missing"),
        Arguments.of("script whose interpreter cannot be executed"),
        Arguments.of("entry over the path limit"),
        Arguments.of("file without execute permission"),
        Arguments.of("directory"),
        Arguments.of("entry that is a regular file"),
        Arguments.of("entry that is a link to itself"),
        Arguments.of("entry that cannot be searched"),
        Arguments.of("empty executable file"),
        Arguments.of("dangling link")
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("firstMatchShapes")
  void bareNameBehindFirstEntryThatCannotRunItReachesWhatThePlainStartReaches(String shape, @TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path second = Files.createDirectories(scratch.resolve("second"));
    printingItsDollarZero(second.resolve(NAME));
    String first = firstEntry(shape, scratch);
    Path locked = scratch.resolve("first");
    try {
      String outcome = searchedThrough(Optional.of(first + ":" + second), scratch, NAME);

      assertThat(wrappedOf(outcome))
          .isEqualTo(plainOf(outcome));
    } finally {
      if (Files.isDirectory(locked)) {
        Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
      }
    }
  }

  static Stream<Arguments> nothingRunsShapes() {
    return Stream.of(
        Arguments.of("over the path limit, then nothing", LONG_ENTRY + ":/usr/bin"),
        Arguments.of("cannot be searched, then over the path limit", "LOCKED:" + LONG_ENTRY),
        Arguments.of("missing interpreter only", "MISSING"),
        Arguments.of("interpreter cannot be executed only", "NOEXEC")
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("nothingRunsShapes")
  void bareNameNoEntryCanRunGetsThePlainStartsErrno(String shape, String searchPath, @TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String path = searchPath;
    if (path.contains("LOCKED")) {
      path = path.replace("LOCKED", firstEntry("entry that cannot be searched", scratch));
    } else if (path.equals("MISSING")) {
      path = firstEntry("script whose interpreter is missing", scratch);
    } else if (path.equals("NOEXEC")) {
      path = firstEntry("script whose interpreter cannot be executed", scratch);
    }
    try {
      String outcome = searchedThrough(Optional.of(path), scratch, NAME);

      assertThat(wrappedOf(outcome))
          .isEqualTo(plainOf(outcome))
          .startsWith("refused ");
    } finally {
      Path locked = scratch.resolve("first");
      if (Files.isDirectory(locked)) {
        Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
      }
    }
  }

  @Test
  void bareNameOnRelativeEntryUnderTheLimitThatTheWorkingDirectoryTakesOverItRunsAsThePlainStartRunsIt(
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    printingItsDollarZero(scratch.resolve(NAME));
    String entry = dots(PATH_LIMIT - NAME.length() - 10);

    String outcome = searchedThrough(Optional.of(entry + ":/usr/bin"), scratch, NAME);

    assertThat(wrappedOf(outcome)
        .replace(entry, "<dots>"))
        .isEqualTo(plainOf(outcome)
            .replace(entry, "<dots>"));
  }

  @Test
  void relativePathUnderTheLimitThatTheWorkingDirectoryTakesOverItRunsAsThePlainStartRunsIt(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    printingItsDollarZero(scratch.resolve(NAME));
    String entry = dots(PATH_LIMIT - NAME.length() - 10);

    String outcome = searchedThrough(Optional.of("/usr/bin"), scratch, entry + "/" + NAME);

    assertThat(wrappedOf(outcome)
        .replace(entry, "<dots>"))
        .isEqualTo(plainOf(outcome)
            .replace(entry, "<dots>"));
  }

  static Stream<Arguments> pathShapes() {
    return Stream.of(
        Arguments.of("script whose interpreter is missing", "first/" + NAME),
        Arguments.of("script whose interpreter cannot be executed", "first/" + NAME),
        Arguments.of("directory", "first/" + NAME),
        Arguments.of("file without execute permission", "first/" + NAME),
        Arguments.of("empty executable file", "first/" + NAME),
        Arguments.of("dangling link", "first/" + NAME),
        Arguments.of("trailing slash on a file", "first/" + NAME + "/")
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("pathShapes")
  void relativePathOfEveryShapeGetsWhatThePlainStartGets(String shape, String command, @TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String layoutShape = shape.equals("trailing slash on a file") ? "file without execute permission" : shape;
    if (shape.equals("trailing slash on a file")) {
      firstEntry(layoutShape, scratch);
      printingItsDollarZero(scratch.resolve("first")
          .resolve(NAME));
    } else {
      firstEntry(layoutShape, scratch);
    }

    String outcome = searchedThrough(Optional.of("/usr/bin"), scratch, command);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome));
  }

  @Test
  void bareNameBehindEntryWhoseJoinedSpellingPassesThePathLimitIsFoundLaterAsThePlainStartFindsIt(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path real = Files.createDirectories(scratch.resolve("real"));
    printingItsDollarZero(real.resolve(NAME));

    String outcome = searchedThrough(Optional.of(longAbsoluteEntry() + ":" + real), scratch, NAME);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .startsWith("ran ");
  }

  @Test
  void missingBareNameAfterEntryPastThePathLimitGetsThePlainStartsErrno(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();

    String outcome = searchedThrough(Optional.of(longAbsoluteEntry() + ":/usr/bin"), scratch, "warden-test-missing-everywhere");

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .startsWith("refused ");
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"missing", "directory"})
  void bareNameWhoseFirstMatchNamesInterpreterThatCannotRunRunsTheLaterMatchAsThePlainStartDoes(String interpreter,
      @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path first = Files.createDirectories(scratch.resolve("first"));
    Path second = Files.createDirectories(scratch.resolve("second"));
    executable(first.resolve(NAME), "#!" + (interpreter.equals("missing") ? "/nonexistent/warden-test-interpreter" : scratch) + "\n");
    printingItsDollarZero(second.resolve(NAME));

    String outcome = searchedThrough(Optional.of(first + ":" + second), scratch, NAME);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .startsWith("ran ");
  }

  @Test
  void bareNameBehindShortRelativeEntryUnderDeepWorkingDirectoryRunsAsThePlainStartRunsIt(@TempDir Path scratchParameter)
      throws IOException {
    Path deep = deepDirectory(scratchParameter.toRealPath());
    String name = "warden-test-deep-" + "t".repeat(40);
    inDirectory(deep, "mkdir q && printf '#!/bin/sh\\nprintf \"%s\" \"$0\"\\n' > q/" + name + " && chmod 700 q/" + name);
    try {
      String outcome = searchedThrough(Optional.of("q"), deep, name);

      assertThat(wrappedOf(outcome))
          .isEqualTo(plainOf(outcome));
    } finally {
      inDirectory(deep, "rm q/" + name + " && rmdir q");
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"script", "binary"})
  void relativeProgramUnderDeepWorkingDirectoryGetsWhatThePlainStartGets(String kind, @TempDir Path scratchParameter)
      throws IOException {
    Path deep = deepDirectory(scratchParameter.toRealPath());
    String name = "warden-test-deep-" + "t".repeat(40);
    String create = kind.equals("script") ? "printf '#!/bin/sh\\necho deep-script-ran\\n' > q/" + name : "cp /bin/echo q/" + name;
    inDirectory(deep, "mkdir q && " + create + " && chmod 700 q/" + name);
    try {
      List<String> command = List.of("q/" + name, "deep-binary-ran");

      String wrapped = outcomeOf(() -> TestProcesses.start(command, deep, Map.of()), command);
      String plain = outcomeOf(() -> TestProcesses.startWithoutTheWrapper(command, deep, Map.of()), command);

      assertThat(wrapped)
          .isEqualTo(plain);
    } finally {
      inDirectory(deep, "rm q/" + name + " && rmdir q");
    }
  }

  @Test
  void bareNameDeniedAtOneEntryAndStoppedAtLaterOneGetsThePlainStartsErrno(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path locked = Files.createDirectories(scratch.resolve("locked"));
    Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
    try {
      String outcome = searchedThrough(Optional.of(locked + ":" + scratch.resolve("d".repeat(300))), scratch,
          "warden-test-nowhere");

      assertThat(wrappedOf(outcome))
          .isEqualTo(plainOf(outcome))
          .startsWith("refused ");
    } finally {
      Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  void bareNameStoppedAtEntryOverTheNameLimitAfterMissingOneGetsWhatThePlainStartGets(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();

    String outcome = searchedThrough(Optional.of(scratch.resolve("missing") + ":" + scratch.resolve("d".repeat(300)) + ":/usr/bin"),
        scratch, "true");

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome));
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"warden-test-search-tool", "warden-test-not-here"})
  void bareNameOnPathOfOnlyColonsIsSearchedAsThePlainStartDoes(String name, @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    printingItsDollarZero(scratch.resolve(NAME));

    String outcome = searchedThrough(Optional.of(":::"), scratch, name);

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome));
  }

  @Test
  void bareNameBehindEntryThatIsLinkToFileThenDanglingLinkGetsThePlainStartsErrno(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path file = Files.writeString(scratch.resolve("file"), "x");
    Path link = Files.createSymbolicLink(scratch.resolve("link"), file);
    Path dangling = Files.createSymbolicLink(scratch.resolve("dangling"), scratch.resolve("absent"));

    String outcome = searchedThrough(Optional.of(link + ":" + dangling), scratch, "warden-test-nowhere");

    assertThat(wrappedOf(outcome))
        .isEqualTo(plainOf(outcome))
        .startsWith("refused ");
  }

  private static String longAbsoluteEntry() {
    StringBuilder entry = new StringBuilder();
    while (entry.length() < PATH_LIMIT - 14) {
      entry.append('/')
          .append("a".repeat(200));
    }
    return entry.toString();
  }

  private static Path directoryOfLength(Path scratch, int length) throws IOException {
    StringBuilder directory = new StringBuilder(scratch.toString());
    while (directory.length() < length) {
      int remaining = length - directory.length();
      directory.append('/')
          .append("d".repeat(remaining > 201 ? Math.min(200, remaining - 3) : remaining - 1));
    }
    return Files.createDirectories(Path.of(directory.toString()));
  }

  private static Path deepDirectory(Path scratch) throws IOException {
    Path deep = scratch;
    while (deep.toString()
        .length() < PATH_LIMIT - 64) {
      deep = deep.resolve("c".repeat(Math.min(200, PATH_LIMIT - 49 - deep.toString()
          .length())));
    }
    return Files.createDirectories(deep);
  }

  private static void inDirectory(Path directory, String shell) throws IOException {
    List<String> command = List.of("/bin/sh", "-c", shell);

    SandboxExecResult result = TestProcesses.completed(TestProcesses.start(command, directory, Map.of()), Duration.ofSeconds(10),
        command);

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, ""));
  }

  private static String outcomeOf(Callable<Process> start, List<String> command) {
    try {
      Process process = start.call();
      process.getOutputStream()
          .close();
      return "ran " + TestProcesses.completed(process, Duration.ofSeconds(10), command)
          .toString()
          .replaceAll("thread '([^']*)' \\(\\d+\\) panicked", "thread '$1' (<thread id>) panicked");
    } catch (IOException refused) {
      return "refused " + refused.getMessage();
    } catch (Exception unexpected) {
      return "threw " + unexpected.getClass()
          .getSimpleName();
    }
  }

  private static String dots(int length) {
    StringBuilder entry = new StringBuilder(".");
    while (entry.length() + 2 <= length) {
      entry.append("/.");
    }
    return entry.toString();
  }

  private static String firstEntry(String shape, Path scratch) throws IOException {
    Path first = scratch.resolve("first");
    switch (shape) {
      case "script whose interpreter is missing" -> {
        Files.createDirectories(first);
        executable(first.resolve(NAME), "#!/nonexistent-warden-test-interpreter\nprintf '%s' \"$0\"\n");
      }
      case "script whose interpreter cannot be executed" -> {
        Files.createDirectories(first);
        Path interpreter = Files.writeString(scratch.resolve("interpreter"), "#!/bin/sh\n");
        Files.setPosixFilePermissions(interpreter, PosixFilePermissions.fromString("rw-------"));
        executable(first.resolve(NAME), "#!" + interpreter + "\nprintf '%s' \"$0\"\n");
      }
      case "entry over the path limit" -> {
        return LONG_ENTRY;
      }
      case "file without execute permission" -> {
        Files.createDirectories(first);
        Files.writeString(first.resolve(NAME), "#!/bin/sh\nprintf '%s' \"$0\"\n");
        Files.setPosixFilePermissions(first.resolve(NAME), PosixFilePermissions.fromString("rw-------"));
      }
      case "directory" -> Files.createDirectories(first.resolve(NAME));
      case "entry that is a regular file" -> Files.writeString(first, "x");
      case "entry that is a link to itself" -> Files.createSymbolicLink(first, first);
      case "entry that cannot be searched" -> {
        Files.createDirectories(first);
        printingItsDollarZero(first.resolve(NAME));
        Files.setPosixFilePermissions(first, PosixFilePermissions.fromString("---------"));
      }
      case "empty executable file" -> {
        Files.createDirectories(first);
        executable(first.resolve(NAME), "");
      }
      case "dangling link" -> {
        Files.createDirectories(first);
        Files.createSymbolicLink(first.resolve(NAME), scratch.resolve("nowhere"));
      }
      default -> throw new IllegalArgumentException(shape);
    }
    return first.toString();
  }

  private static void printingItsDollarZero(Path script) throws IOException {
    executable(script, "#!/bin/sh\nprintf '%s' \"$0\"\n");
  }

  private static void executable(Path script, String text) throws IOException {
    Files.writeString(script, text);
    Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwx------"));
  }

  private static String searchedThrough(Optional<String> searchPath, Path scratch, String name) throws IOException {
    return probed(searchPath, scratch, name)
        .getFirst();
  }

  private static List<String> probed(Optional<String> searchPath, Path scratch, String name) throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i"));
    searchPath.ifPresent(path -> command.add("PATH=" + path));
    command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), PathSearchProbe.class.getName(), name));
    SandboxExecResult probed = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), Duration.ofSeconds(60),
        command);
    List<String> lines = probed.output()
        .replace(scratch.toString(), "<scratch>")
        .replace(LONG_ENTRY, "<long entry>")
        .lines()
        .filter(line -> line.startsWith("name-") || line.startsWith("inherited-"))
        .toList();
    System.out.println("[path search] " + lines);
    assertThat(lines)
        .hasSize(2);
    return lines;
  }

  private static String wrappedOf(String outcome) {
    return outcome.replaceFirst("^\\w+-\\d+ wrapped=\\[(.*)\\] plain=\\[.*\\]$", "$1");
  }

  private static String plainOf(String outcome) {
    return outcome.replaceFirst("^\\w+-\\d+ wrapped=\\[.*\\] plain=\\[(.*)\\]$", "$1");
  }

  @Test
  void pathEntryValidInTheJvmsEncodingIsSearchedAsThePlainStartSearchesIt(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    inDirectory(scratch, "d=$(printf 'd\\303\\251') && mkdir \"$d\" && printf '#!/bin/sh\\nprintf found\\n' > \"$d/" + NAME
        + "\" && chmod 700 \"$d/" + NAME + "\"");

    String outcome = encodedSearch(scratch, scratch + "/d\\303\\251");

    assertThat(outcome)
        .isEqualTo("search wrapped=[ran found] plain=[ran found]");
  }

  @Test
  void pathEntryWithByteInvalidInTheJvmsEncodingIsSearchedAsTheJvmDecodedIt(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    StringBuilder entry = new StringBuilder("/nonexistent-warden-test-encoding");
    while (entry.length() < PATH_LIMIT - NAME.length() - 4) {
      int component = Math.min(200, PATH_LIMIT - NAME.length() - 5 - entry.length());
      entry.append('/')
          .append("e".repeat(component));
    }

    String outcome = encodedSearch(scratch, entry + "\\377");

    assertThat(outcome)
        .isEqualTo("search wrapped=[refused error: " + NAME_TOO_LONG + "] plain=[refused error: 2]");
  }

  private static String encodedSearch(Path scratch, String pathFormat) throws IOException {
    String java = Path.of(System.getProperty("java.home"), "bin", "java")
        .toString();
    List<String> command = List.of("/bin/sh", "-c", EncodingProbe.LAUNCH, "sh", "PATH", pathFormat, MAC ? "none" : "C.UTF-8", java,
        System.getProperty("java.class.path"), EncodingProbe.class.getName(), "search", NAME);
    List<String> lines = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), Duration.ofSeconds(60), command)
        .output()
        .lines()
        .filter(line -> line.startsWith("search "))
        .toList();
    assertThat(lines)
        .hasSize(1);
    return lines.getFirst();
  }

  @Test
  void pathEntryWithByteInvalidInTheJvmsEncodingRunsTheProgramOfItsDecodedSpellingWherePlainStartRunsTheRawOne(
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    inDirectory(scratch, "d=$(printf 'd\\357\\277\\275') && mkdir \"$d\" && printf '#!/bin/sh\\nprintf decoded\\n' > \"$d/"
        + NAME + "\" && chmod 700 \"$d/" + NAME + "\" && { r=$(printf 'd\\377'); mkdir \"$r\" 2>/dev/null"
        + " && printf '#!/bin/sh\\nprintf raw\\n' > \"$r/" + NAME + "\" && chmod 700 \"$r/" + NAME + "\" || true; }");

    String outcome = encodedSearch(scratch, scratch + "/d\\377");

    assertThat(outcome)
        .isEqualTo("search wrapped=[ran decoded] plain=[" + (MAC ? "refused error: 2" : "ran raw") + "]");
  }
}
