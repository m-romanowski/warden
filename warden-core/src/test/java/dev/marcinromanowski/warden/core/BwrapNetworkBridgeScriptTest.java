package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class BwrapNetworkBridgeScriptTest {

  private static final BwrapSessionPaths SESSION_PATHS =
      new BwrapSessionPaths(Path.of("/var/lib/warden/sessions/abc"), true);
  private static final BwrapSessionPaths SESSION_PATHS_WITHOUT_CONTROL_PLANE =
      new BwrapSessionPaths(Path.of("/var/lib/warden/sessions/abc"), false);
  private static final Path SOCAT = Path.of("/opt/vendored/socat");
  private static final Path SLEEP = Path.of("/usr/bin/sleep");
  private static final Path HOST_SLEEP = Path.of("/bin/sleep");
  private static final Set<String> DASH_BUILTINS = Set.of("set", "[", ":", "true", "echo", "exit", "break");
  private static final List<TerminalMode> TERMINAL_MODES = List.of(TerminalMode.NONE, TerminalMode.EMBEDDED);
  private static final Set<String> RESERVED_WORDS = Set.of("if", "then", "else", "elif", "fi", "while", "until", "do", "done", "!", "{",
      "}");
  private static final String SHELL = "/bin/sh";
  private static final String CLOSED = " 3<&- 4<&-";
  private static final int CONNECTIONS = SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS;

  @Test
  void keepsaHalfClosedEgressConnectionOpenForTheProxysIdleTimeoutOf300Seconds() {
    String script = BwrapNetworkBridgeScript.generate(SESSION_PATHS, SOCAT, SLEEP, Optional.of(4096), CONNECTIONS, TerminalMode.NONE);

    assertThat(BwrapNetworkBridgeScript.egressBridge("socat", 18080, "proxy.sock"))
        .containsExactly("socat", "-t", "300", "TCP-LISTEN:18080,bind=127.0.0.1,fork", "UNIX-CONNECT:proxy.sock");
    assertThat(script.lines()
        .filter(line -> line.contains("TCP-LISTEN:"))
        .toList())
        .singleElement()
        .asString()
        .startsWith("'" + SOCAT + "' -t 300 TCP-LISTEN:18080,bind=127.0.0.1,fork UNIX-CONNECT:")
        .endsWith(" </dev/null >/dev/null 2>&1" + CLOSED + " &");
  }

  @ParameterizedTest
  @ValueSource(ints = {SandboxLimits.MIN_CONTROL_PLANE_CONNECTIONS, SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS,
      SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS})
  void runsOneReconnectLoopForEveryControlPlaneConnectionItIsGivenAndNoneWithoutaControlPlane(int connections) {
    String loop = "while :; do '" + SOCAT + "' -t 300 UNIX-CONNECT:'" + SESSION_PATHS.inSandboxControlSocket()
        .orElseThrow() + "' TCP:127.0.0.1:4096,retry=30,interval=0.2,forever 2>/dev/null || true; '" + SLEEP + "' 0.2; done" + CLOSED
        + " &";

    assertThat(BwrapNetworkBridgeScript.generate(SESSION_PATHS, SOCAT, SLEEP, Optional.of(4096), connections, TerminalMode.NONE)
        .lines()
        .filter(line -> line.startsWith("while :;")))
        .hasSize(connections)
        .containsOnly(loop);
    assertThat(BwrapNetworkBridgeScript.generate(SESSION_PATHS_WITHOUT_CONTROL_PLANE, SOCAT, SLEEP, Optional.empty(), connections,
        TerminalMode.NONE))
        .doesNotContain("while :;");
  }

  @Test
  void namesSocatByAbsolutePathSoTheSandboxDoesNotResolveItFromPath() {
    String script = BwrapNetworkBridgeScript.generate(SESSION_PATHS, SOCAT, SLEEP, Optional.of(4096), CONNECTIONS, TerminalMode.NONE);

    assertThat(script)
        .contains(SOCAT.toString())
        .doesNotContain("\nsocat ")
        .doesNotContain(" socat ");
  }

  @Test
  void embeddedBootstrapPreservesArgumentsWithoutReadingTheStartupFileItsEnvironmentNames(@TempDir Path root) throws Exception {
    Path listener = root.resolve("listener");
    Files.writeString(listener, "#!/bin/sh\nexit 0\n");
    Files.setPosixFilePermissions(listener, PosixFilePermissions.fromString("rwx------"));
    Path marker = root.resolve("startup-was-read");
    Path startup = root.resolve(".bashrc");
    Files.writeString(startup, "printf STARTUP_WAS_READ; touch '" + marker + "'\n");
    BwrapSessionPaths paths = new BwrapSessionPaths(root, false);
    standInLoader(paths, Path.of(SHELL));
    Path script = root.resolve("bridge.sh");
    Files.writeString(script, BwrapNetworkBridgeScript.generate(paths, listener, HOST_SLEEP, Optional.empty(), CONNECTIONS,
        TerminalMode.EMBEDDED));
    String payload = "print join(qq{\\n}, map { qq{$_=[$ENV{$_}]} } qw(PS4)); "
        + "print qq{\\nARGS=}, join(q{|}, map { qq{[$_]} } @ARGV), qq{\\n}; exit 23;";
    Process process = TestProcesses.start(List.of(SHELL, script.toString(), "/usr/bin/perl", "-e", payload,
        "one two", "", "literal'$value"), root, java.util.Map.of(
        "HOME", root.toString(), "ENV", startup.toString(), "PS4", "fourth prompt"));
    try {
      process.getOutputStream()
          .close();
      assertThat(process.waitFor(java.time.Duration.ofSeconds(5)))
          .isTrue();
      String output = new String(process.getInputStream()
          .readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
      assertThat(process.exitValue())
          .isEqualTo(23);
      assertThat(output)
          .contains("PS4=[fourth prompt]", "ARGS=[one two]|[]|[literal'$value]")
          .doesNotContain("STARTUP_WAS_READ");
      assertThat(marker)
          .doesNotExist();
    } finally {
      process.destroyForcibly();
    }
  }

  @Test
  void relayDiagnosticsStayOutOfPayloadOutputAndPreserveItsExitStatus(@TempDir Path root) throws Exception {
    Path helper = root.resolve("bridge-listener");
    Files.writeString(helper,
        """
        #!/bin/sh
        case "$*" in
          *TCP-LISTEN:*)
            printf 'BRIDGE_DIAGNOSTIC\\n' >&2
            : > "$0.ready"
            ;;
        esac
        """);
    Files.setPosixFilePermissions(helper, PosixFilePermissions.fromString("rwx------"));
    BwrapSessionPaths paths = new BwrapSessionPaths(root, false);
    standInLoader(paths, Path.of(SHELL));
    Path script = root.resolve("bridge.sh");
    Files.writeString(script, BwrapNetworkBridgeScript.generate(paths, helper, HOST_SLEEP, Optional.empty(), CONNECTIONS,
        TerminalMode.NONE));
    String payload =
        """
        i=0
        while [ ! -f "$1" ] && [ "$i" -lt 100 ]; do
          sleep .01
          i=$((i + 1))
        done
        [ -f "$1" ] || exit 1
        printf 'PAYLOAD_OUTPUT\\n'
        printf 'PAYLOAD_ERROR\\n' >&2
        exit 23
        """;
    SandboxExecResult result = TestProcesses.run(List.of(SHELL, script.toString(), SHELL, "-c", payload,
        "payload", helper + ".ready"));
    assertThat(result.exitCode())
        .isEqualTo(23);
    assertThat(result.output())
        .contains("PAYLOAD_OUTPUT", "PAYLOAD_ERROR")
        .doesNotContain("BRIDGE_DIAGNOSTIC");
  }

  @Test
  void thePayloadDoesNotInheritTheBridgeListenerAsItsOwnChild(@TempDir Path root) throws Exception {
    Path helperReady = root.resolve("helper-ready");
    Path helperStopped = root.resolve("helper-stopped");
    Path release = root.resolve("release");
    Path helper = root.resolve("bridge-listener");
    Files.writeString(helper,
        """
        #!/bin/sh
        case "$*" in
          *TCP-LISTEN:*)
            exec </dev/null >/dev/null 2>&1
            : > "$0.ready"
            i=0
            while [ ! -f "$0.release" ] && [ "$i" -lt 100 ]; do
              sleep .02
              i=$((i + 1))
            done
            : > "$0.stopped"
            ;;
        esac
        """.replace("$0.ready", helperReady.toString())
        .replace("$0.release", release.toString())
        .replace("$0.stopped", helperStopped.toString()));
    Files.setPosixFilePermissions(helper, PosixFilePermissions.fromString("rwx------"));
    BwrapSessionPaths paths = new BwrapSessionPaths(root, false);
    standInLoader(paths, Path.of(SHELL));
    Path script = root.resolve("bridge.sh");
    Files.writeString(script, BwrapNetworkBridgeScript.generate(paths, helper, HOST_SLEEP, Optional.empty(), CONNECTIONS,
        TerminalMode.NONE));
    String payload = "use POSIX qw(WNOHANG); "
        + "for (1..300) { last if -e $ARGV[0]; select(undef,undef,undef,.005); } "
        + "die 'listener not ready' unless -e $ARGV[0]; "
        + "print 'PAYLOAD_CHILD=' . waitpid(-1,WNOHANG) . \"\\n\";";
    try {
      SandboxExecResult result = TestProcesses.run(List.of(SHELL, script.toString(),
          "/usr/bin/perl", "-e", payload, helperReady.toString()));
      assertThat(result.exitCode())
          .isZero();
      assertThat(result.output())
          .contains("PAYLOAD_CHILD=-1");
      assertThat(helperStopped)
          .doesNotExist();
    } finally {
      Files.writeString(release, "release");
    }
  }

  @Test
  void runsTheSocatThatLivesUnderThePathContainingSpaces(@TempDir Path tempDirParameter) throws IOException {
    Path tools = tempDirParameter.resolve("my tools");
    Files.createDirectories(tools);
    Path socat = tools.resolve("socat stub");
    Files.writeString(socat, "#!/bin/sh\nexit 0\n");
    Files.setPosixFilePermissions(socat, PosixFilePermissions.fromString("rwx------"));
    Path sessionDirectory = tempDirParameter.resolve("my session");
    Files.createDirectories(sessionDirectory);
    BwrapSessionPaths sessionPaths = new BwrapSessionPaths(sessionDirectory, false);
    Files.writeString(sessionPaths.payloadShell(), "#!/bin/sh\nshell=\"$1\"\nshift\nexec \"$shell\" \"$@\"\n");
    Files.setPosixFilePermissions(sessionPaths.payloadShell(), PosixFilePermissions.fromString("rwx------"));
    Files.createSymbolicLink(sessionPaths.targetBinary(), Path.of(SHELL));
    Path spacedProgram = tools.resolve("print it");
    Files.writeString(spacedProgram, "#!/bin/sh\nfor a in \"$@\"; do printf '[%s]' \"$a\"; done\n");
    Files.setPosixFilePermissions(spacedProgram, PosixFilePermissions.fromString("rwx------"));
    Path script = tempDirParameter.resolve("bridge.sh");
    Files.writeString(script, BwrapNetworkBridgeScript.generate(sessionPaths, socat, HOST_SLEEP, Optional.empty(), CONNECTIONS,
        TerminalMode.NONE));

    assertThat(Files.readAllLines(script))
        .anySatisfy(line -> assertThat(line.strip())
            .startsWith("exec '" + sessionPaths.payloadShell() + "' '" + sessionPaths.targetBinary() + "' -c ")
        );

    SandboxExecResult result = TestProcesses.run(
        List.of(SHELL, script.toString(), spacedProgram.toString(), "one two", "", "three")
    );

    assertThat(result.output())
        .contains("[one two][][three]");
    assertThat(result)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  @Test
  void runsEveryExternalCommandByAbsolutePathAndEveryOtherCommandAsDashBuiltinInEveryShapeOfTheScript() {
    List<String> outsideTheRule = new ArrayList<>();
    for (boolean withControlSocket : new boolean[] {false, true}) {
      for (Optional<Integer> controlPlanePort : List.of(Optional.<Integer>empty(), Optional.of(4096))) {
        for (Path socat : List.of(SOCAT, Path.of("/opt/my tools/so'cat"))) {
          for (Path sleep : List.of(SLEEP, Path.of("/opt/my tools/sl'eep"))) {
            for (TerminalMode mode : TERMINAL_MODES) {
              String shape = "controlSocket=" + withControlSocket + " port=" + controlPlanePort + " socat=" + socat + " sleep=" + sleep
                  + " mode=" + mode;
              BwrapSessionPaths paths = new BwrapSessionPaths(Path.of("/var/lib/warden/sessions/abc"), withControlSocket);
              List<String> commands = commands(BwrapNetworkBridgeScript.generate(paths, socat, sleep, controlPlanePort, CONNECTIONS,
                  mode));
              if (!commands.contains(socat.toString()) || !commands.contains(sleep.toString())) {
                outsideTheRule.add(shape + " runs no " + socat + " or no " + sleep + ": " + commands);
              }
              commands.stream()
                  .filter(command -> !command.startsWith("/") && !DASH_BUILTINS.contains(command))
                  .forEach(command -> outsideTheRule.add(shape + " runs " + command));
            }
          }
        }
      }
    }

    assertThat(outsideTheRule)
        .isEmpty();
  }

  @Test
  void everyPlumbingCommandRunsWithoutTheEnvironmentAndGateDescriptorsAndOnlyTheLoadersExecKeepsThemInEveryShape() {
    List<String> outsideTheRule = new ArrayList<>();
    for (boolean withControlSocket : new boolean[] {false, true}) {
      for (Optional<Integer> controlPlanePort : List.of(Optional.<Integer>empty(), Optional.of(4096))) {
        for (TerminalMode mode : TERMINAL_MODES) {
          BwrapSessionPaths paths = new BwrapSessionPaths(Path.of("/var/lib/warden/sessions/abc"), withControlSocket);
          List<String> lines = BwrapNetworkBridgeScript.generate(paths, SOCAT, SLEEP, controlPlanePort, CONNECTIONS, mode)
              .lines()
              .toList();
          int plumbing = 0;
          for (String line : lines) {
            boolean runsPlumbing = line.contains(SOCAT.toString()) || line.contains(SLEEP.toString());
            plumbing += runsPlumbing ? 1 : 0;
            boolean closesTheJobsGroup = line.equals(")" + CLOSED);
            if (runsPlumbing != line.contains(CLOSED) && !closesTheJobsGroup) {
              outsideTheRule.add(mode + ": " + line);
            }
          }
          assertThat(lines)
              .containsOnlyOnce(")" + CLOSED);
          assertThat(plumbing)
              .isEqualTo(controlPlanePort.isPresent() ? 3 + CONNECTIONS : 3);
          assertThat(lines.getLast())
              .isEqualTo("exec '" + paths.payloadShell() + "'" + (mode == TerminalMode.EMBEDDED ? " --terminal" : "") + " '"
                  + paths.targetBinary() + "' -c 'exec \"$0\" \"$@\"' \"$@\"");
        }
      }
    }

    assertThat(outsideTheRule)
        .isEmpty();
  }

  @Test
  void readsQuotedPathAsOneCommandAndBareNameAsItsOwn() {
    String script = "x=$((1 + 2))\nif 'a b'/c 2>/dev/null && [ -S 'd' ]; then\n  echo \"e f\" >&2\nfi\n"
        + "while :; do sleep 1; done &\nexec '/p'\\''q' -c 'exec \"$0\"'\n";

    assertThat(commands(script))
        .containsExactly("a b/c", "[", "echo", ":", "sleep", "/p'q");
  }

  private static void standInLoader(BwrapSessionPaths paths, Path finalShell) throws IOException {
    Files.writeString(paths.payloadShell(), "#!/bin/sh\nif [ \"$1\" = --terminal ]; then shift; fi\nshell=\"$1\"\nshift\n"
        + "exec \"$shell\" \"$@\"\n");
    Files.setPosixFilePermissions(paths.payloadShell(), PosixFilePermissions.fromString("rwx------"));
    Files.createSymbolicLink(paths.targetBinary(), finalShell);
  }

  private static List<String> commands(String script) {
    List<String> commands = new ArrayList<>();
    List<String> words = new ArrayList<>();
    StringBuilder word = new StringBuilder();
    boolean inWord = false;
    int at = 0;
    while (at < script.length()) {
      char next = script.charAt(at);
      if (next == '\'' || next == '"') {
        int end = closing(script, at, next);
        word.append(script, at + 1, end);
        inWord = true;
        at = end + 1;
      } else if (next == '\\') {
        word.append(script.charAt(at + 1));
        inWord = true;
        at += 2;
      } else if (next == '$' && at + 1 < script.length() && script.charAt(at + 1) == '(') {
        int end = closingParenthesis(script, at + 1);
        word.append(script, at, end + 1);
        inWord = true;
        at = end + 1;
      } else if (next == '#' && !inWord) {
        int end = script.indexOf('\n', at);
        at = end < 0 ? script.length() : end;
      } else if (next == ' ' || next == '\t') {
        inWord = endWord(word, words, inWord);
        at++;
      } else if ("\n;&|()".indexOf(next) >= 0 && !(next == '&' && at > 0 && "<>".indexOf(script.charAt(at - 1)) >= 0)) {
        inWord = endWord(word, words, inWord);
        commandOf(words)
            .ifPresent(commands::add);
        words.clear();
        at++;
      } else {
        word.append(next);
        inWord = true;
        at++;
      }
    }
    endWord(word, words, inWord);
    commandOf(words)
        .ifPresent(commands::add);
    return commands;
  }

  private static boolean endWord(StringBuilder word, List<String> words, boolean inWord) {
    if (inWord) {
      words.add(word.toString());
      word.setLength(0);
    }
    return false;
  }

  private static Optional<String> commandOf(List<String> words) {
    int at = 0;
    while (at < words.size() && beforeTheCommand(words.get(at))) {
      at++;
    }
    if (at < words.size() && "exec".equals(words.get(at))) {
      at++;
    }
    return at < words.size() ? Optional.of(words.get(at)) : Optional.empty();
  }

  private static boolean beforeTheCommand(String word) {
    return RESERVED_WORDS.contains(word) || word.matches("[A-Za-z_][A-Za-z0-9_]*=.*") || word.matches("[0-9]*[<>].*");
  }

  private static int closing(String script, int opening, char quote) {
    int at = opening + 1;
    while (script.charAt(at) != quote || quote == '"' && script.charAt(at - 1) == '\\') {
      at++;
    }
    return at;
  }

  private static int closingParenthesis(String script, int opening) {
    int depth = 0;
    int at = opening;
    do {
      depth += script.charAt(at) == '(' ? 1 : script.charAt(at) == ')' ? -1 : 0;
      at++;
    } while (depth > 0);
    return at - 1;
  }
}
