package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketTerminalEnforcementTest {
  @TempDir
  Path temporary;

  @ParameterizedTest
  @CsvSource({
      "INHERIT,false,node", "EMBEDDED,false,node", "INHERIT,false,script", "EMBEDDED,false,script",
      "INHERIT,false,inject", "EMBEDDED,false,inject", "NONE,false,node", "NONE,false,script",
      "NONE_HEADLESS,false,node", "NONE_HEADLESS,false,script", "NONE,false,launcher"
  })
  void payloadPtyCreationRequiresThePublicOptInAndNeverEnablesInputInjection(
      String terminalMode,
      boolean allowPty,
      String program
  ) throws Exception {
    Path source = copy("pty-capability-probe.c");
    Path executable = temporary.resolve("pty-capability-probe");
    SandboxExecResult compilation = TestProcesses.run(List.of("/usr/bin/cc", "-Wall", "-Wextra", "-o",
        executable.toString(), source.toString()));
    assertThat(compilation.exitCode())
        .isZero();
    boolean embedded = terminalMode.equals("EMBEDDED");
    Path harness = copy(embedded ? "embedded-runner.py" : "terminal-harness.py");
    boolean headless = terminalMode.equals("NONE_HEADLESS");
    String scenario = embedded ? "embedded-pty-check" : headless ? "headless" : terminalMode.equals("NONE") ? "none" : "pty-check";
    List<String> java = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "-Dwarden.test.payloadPty=" + allowPty, "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionSocketTerminalMain.class.getName(), temporary.toString(), scenario));
    java.addAll(program.equals("script")
        ? List.of("/usr/bin/script", "-q", "/dev/null", "/bin/sh", "-c",
            "test -t 0 && test -t 1 && test -t 2 && echo OWN_SCRIPT_READY")
        : List.of(executable.toString(), program));
    List<String> command = embedded || headless ? java : new ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I",
        harness.toString(), temporary.toString(), "pty-check"));
    if (!embedded && !headless) {
      command.addAll(java);
    }
    SandboxExecResult result = TestProcesses.run(command);
    String output = result.output() + (embedded ? Files.readString(temporary.resolve("embedded-runner.log")) : "");
    if (Files.exists(temporary.resolve("terminal.log"))) {
      output += Files.readString(temporary.resolve("terminal.log"));
    }
    System.out.println(output);
    assertThat(result.exitCode())
        .isZero();
    String status = Files.readString(temporary.resolve("status"));
    if (program.equals("launcher")) {
      assertThat(status)
          .isEqualTo("Optional[0]");
      assertThat(output)
        .contains("LAUNCHER_ALIAS", "LAUNCHER_NAMED")
          .doesNotContain("TERMINAL_OPEN_READ=1", "TERMINAL_OPEN_WRITE=1", "TERMINAL_OPEN_READ_WRITE=1");
      assertThat(output.substring(output.lastIndexOf("LAUNCHER_NAMED")))
          .contains("TERMINAL_METADATA=0");
      if (!allowPty) {
        assertThat(output)
            .doesNotContain("TERMINAL_METADATA=1");
      }
    } else if (program.equals("inject")) {
      assertThat(status)
          .isEqualTo("Optional[0]");
      assertThat(output)
          .contains("TIOCSTI_RESULT=-1 errno=1");
    } else if (allowPty) {
      assertThat(status)
          .isEqualTo("Optional[0]");
      assertThat(output)
          .contains(program.equals("script") ? "OWN_SCRIPT_READY" : "OWN_PTY_GOT:FAKE-OWN-PTY");
    } else {
      assertThat(status)
          .isNotEqualTo("Optional[0]");
      assertThat(output)
          .contains(program.equals("script") ? "openpty" : "PTY_REFUSED");
    }
  }

  @ParameterizedTest
  @CsvSource({
      "NONE,false,existing", "INHERIT,false,existing", "EMBEDDED,false,existing", "NONE,false,future",
      "INHERIT,false,future", "EMBEDDED,false,future"
  })
  void anotherSessionsTerminalHasTheMeasuredAccessBeforeAndAfterLaunch(
      String terminalMode,
      boolean allowPty,
      String kind
  ) throws Exception {
    if (kind.equals("future")) {
      Files.writeString(temporary.resolve("late-terminal-path.ready"), "");
    }
    Path source = copy("pty-capability-probe.c");
    Path executable = temporary.resolve("pty-capability-probe");
    SandboxExecResult compilation = TestProcesses.run(List.of("/usr/bin/cc", "-o", executable.toString(), source.toString()));
    assertThat(compilation.exitCode())
        .isZero();
    Path peer = copy("other-terminal-harness.py");
    boolean embedded = terminalMode.equals("EMBEDDED");
    Path harness = copy(embedded ? "embedded-runner.py" : "terminal-harness.py");
    String scenario = embedded ? "embedded-pty-check" : terminalMode.equals("NONE") ? "none" : "pty-check";
    List<String> java = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "-Dwarden.test.payloadPty=" + allowPty, "-Dwarden.test.terminalException=" + kind.equals("existing"),
        "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionSocketTerminalMain.class.getName(), temporary.toString(), scenario, executable.toString(),
        kind.equals("future") ? "other-file" : "other",
        "__OTHER_TERMINAL__"));
    List<String> inner = embedded ? java : new ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I",
        harness.toString(), temporary.toString(), scenario));
    if (!embedded) {
      inner.addAll(java);
    }
    List<String> command = new ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I", peer.toString(), temporary.toString(), kind));
    command.addAll(inner);
    SandboxExecResult result = TestProcesses.run(command);
    String output = result.output();
    if (Files.exists(temporary.resolve("embedded-runner.log"))) {
      output += Files.readString(temporary.resolve("embedded-runner.log"));
    }
    if (Files.exists(temporary.resolve("terminal.log"))) {
      output += Files.readString(temporary.resolve("terminal.log"));
    }
    System.out.println(output);
    System.out.println(Files.readString(temporary.resolve("other-terminal.json")));
    assertThat(result.exitCode())
        .isZero();
    if (allowPty && kind.equals("future")) {
      assertThat(output)
          .contains("TERMINAL_METADATA=1", "TERMINAL_OPEN_READ=1", "TERMINAL_OPEN_WRITE=1", "TERMINAL_READ=FAKE-OTHER-TERMINAL");
      assertThat(Files.readString(temporary.resolve("other-terminal-output")))
          .contains("FAKE-TERMINAL-WRITE");
    } else {
      assertThat(output)
          .contains("TERMINAL_METADATA=0", "TERMINAL_OPEN_READ=0", "TERMINAL_OPEN_READ_WRITE=0", "TERMINAL_OPEN_WRITE=0")
          .doesNotContain("TERMINAL_READ=FAKE-OTHER-TERMINAL");
    }
    if (terminalMode.equals("NONE") && !(allowPty && kind.equals("future"))) {
      assertThat(output)
          .contains("TERMINAL_OPEN_WRITE=0");
      assertThat(Files.readString(temporary.resolve("other-terminal-output")))
          .doesNotContain("FAKE-TERMINAL-WRITE");
    }
  }

  @Test
  void inheritWithoutTerminalDescriptorsRefusesWithItsTerminalReason() throws Exception {
    SandboxExecResult result = TestProcesses.run(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "--enable-native-access=ALL-UNNAMED",
        "-cp", System.getProperty("java.class.path"), SessionSocketTerminalMain.class.getName(), temporary.toString(),
        "inherit-no-tty", "/usr/bin/true"));
    assertThat(result.exitCode())
        .isNotZero();
    assertThat(result.output())
        .contains("Terminal mode INHERIT requires");
    assertThat(temporary.resolve("closed"))
        .doesNotExist();
  }

  @AfterEach
  void releaseOnlyTheSessionNamedByThisFixturesManifest() throws Exception {
    Path manifest = temporary.resolve("session-directory");
    if (!Files.exists(manifest)) {
      return;
    }
    Path directory = Path.of(Files.readString(manifest)
        .strip());
    assertThat(directory.getParent().getFileName()
        .toString())
        .isEqualTo("warden-sessions");
    assertThat(directory.getFileName()
        .toString())
        .matches("ws-[a-z0-9]{13}");
    assertThat(Files.isSymbolicLink(directory))
        .isFalse();
    boolean ordinaryCloseLeftDirectory = Files.exists(temporary.resolve("closed")) && Files.exists(directory);
    try (var profiles = Files.list(directory.getParent())) {
      for (Path profile : profiles.filter(path -> path.getFileName()
          .toString()
          .startsWith("warden-sandbox-profile-"))
          .toList()) {
        if (Files.isRegularFile(profile, java.nio.file.LinkOption.NOFOLLOW_LINKS)
            && Files.readString(profile)
            .contains('"' + directory.toString() + '"')) {
          Files.delete(profile);
        }
      }
    }
    if (Files.exists(directory)) {
      try (var contents = Files.walk(directory)) {
        for (Path path : contents.sorted(java.util.Comparator.reverseOrder())
            .toList()) {
          Files.delete(path);
        }
      }
    }
    assertThat(ordinaryCloseLeftDirectory)
        .isFalse();
  }

  @RepeatedTest(20)
  void normalJvmExitWithoutCloseReturnsTerminalModesBeforeThePrompt() throws Exception {
    exerciseInheritedTerminal("exit-no-close");
  }

  @RepeatedTest(20)
  void jvmSigtermWithoutCloseReturnsTerminalModesBeforeThePrompt() throws Exception {
    exerciseInheritedTerminal("term-no-close");
  }

  @Test
  void theLauncherWithoutAnyControllingTerminalStillRunsAndClosesThePayload() throws Exception {
    List<String> command = new ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        "import os,sys; os.setsid(); os.execv(sys.argv[1],sys.argv[1:])",
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionSocketTerminalMain.class.getName(), temporary.toString(), "none",
        "/opt/homebrew/bin/python3", "-I", "-c",
            """
            import errno,os
            try:
                os.open('/dev/tty',os.O_RDWR)
            except OSError as failure:
                assert failure.errno in (errno.EPERM,errno.ENXIO,errno.ENOTTY),failure
                print('NO_CONTROLLING_TERMINAL',flush=True)
            else:
                raise AssertionError('Unexpected controlling terminal')
            """));
    SandboxExecResult result = TestProcesses.run(command);
    assertThat(result.exitCode())
        .isZero();
    assertThat(Files.readString(temporary.resolve("terminal.log")))
        .isEqualTo("NO_CONTROLLING_TERMINAL\n");
    assertThat(Files.readString(temporary.resolve("status")))
        .isEqualTo("Optional[0]");
    assertThat(temporary.resolve("closed"))
        .exists();
  }

  @ParameterizedTest
  @ValueSource(strings = {"read", "interrupt", "quit", "resize", "suspend", "bg-suspend", "background-fg", "close",
      "background", "vim", "vim-suspend",
      "less", "kernel", "headless", "kill", "rejoin-kill", "after-exit", "nested", "exit-no-close", "term-no-close",
      "guard", "fork-limit",
      "kill-stopped", "group-kill-stopped", "hup-group-stopped"})
  void theInheritedTerminalRetainsItsForegroundModesAndJobControl(String mode) throws Exception {
    exerciseInheritedTerminal(mode);
  }

  @RepeatedTest(10)
  void foregroundCanReturnBeforeTheResumerObservesTheShell() throws Exception {
    exerciseInheritedTerminal("resumer-late");
    assertThat(temporary.resolve("fg-foreground-observed"))
        .exists();
    assertThat(Files.readString(temporary.resolve("resumer-owner")))
        .isEqualTo("launcher");
  }

  @ParameterizedTest
  @CsvSource({"INHERIT,self-tstp", "INHERIT,self-stop"})
  void selfSuspendingTuisReturnToTheShellAndResumeOnlyThroughFg(String terminalMode, String scenario) throws Exception {
    Path probe = copy("terminal-probe.py");
    Path harness = copy("terminal-harness.py");
    copy("embedded-runner.py");
    String mode = terminalMode.equals("EMBEDDED") ? "embedded-" + scenario : scenario;
    var command = List.of("/opt/homebrew/bin/python3", "-I", harness.toString(), temporary.toString(), mode,
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionSocketTerminalMain.class.getName(), temporary.toString(), mode,
        "/opt/homebrew/bin/python3", "-I", probe.toString(), temporary.toString(), scenario);
    SandboxExecResult result = TestProcesses.run(command);
    String output = result.output();
    if (Files.exists(temporary.resolve("embedded-runner.log"))) {
      output += Files.readString(temporary.resolve("embedded-runner.log"));
    }
    System.out.println(output);
    assertThat(result.exitCode())
        .isZero();
    assertThat(temporary.resolve("fg-issued"))
        .exists();
    assertThat(Files.readString(temporary.resolve("events")))
        .contains("SELF_SUSPEND", "CONT", "SELF_RESUMED", "RESUMED_KEY");
    assertThat(Files.readString(temporary.resolve("status")))
        .isEqualTo("Optional[0]");
    String before = withoutPendingInput(Files.readString(temporary.resolve("before")));
    assertThat(withoutPendingInput(Files.readString(temporary.resolve("paused"))))
        .isEqualTo(before);
    assertThat(withoutPendingInput(Files.readString(temporary.resolve("after"))))
        .isEqualTo(before);
  }

  @ParameterizedTest
  @ValueSource(strings = {"bash", "zsh", "ksh", "tcsh", "dash", "fish"})
  void suspendAndForegroundWorkThroughEachAvailableInteractiveShell(String shell) throws Exception {
    Path executable = shell.equals("fish")
        ? Path.of(System.getenv()
        .getOrDefault("WARDEN_TEST_FISH", "/opt/homebrew/bin/fish")) : Path.of("/bin", shell);
    assumeTrue(Files.isExecutable(executable), "Interactive shell is unavailable: " + executable);
    Files.writeString(temporary.resolve("interactive-shell"), shell + "\n" + executable + "\n");
    exerciseInheritedTerminal("suspend");
  }

  @ParameterizedTest
  @ValueSource(strings = {"tostop-limit", "external-limit", "output-limit"})
  void inheritedTerminalLimitsAreMeasuredWithRealKernelSignals(String mode) throws Exception {
    exerciseInheritedTerminal(mode);
    assertThat(temporary.resolve("limit-observed"))
        .exists();
  }

  @ParameterizedTest
  @ValueSource(strings = {"no-shell", "hangup-running", "hangup-stopped", "shell-exit"})
  void terminalRevocationAndShellExitReleaseThePublicLaunch(String mode) throws Exception {
    Path probe = copy("terminal-probe.py");
    Path harness = copy("terminal-lifetime.py");
    var command = List.of("/opt/homebrew/bin/python3", "-I", harness.toString(), temporary.toString(), mode,
        Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionSocketTerminalMain.class.getName(), temporary.toString(), mode,
        "/opt/homebrew/bin/python3", "-I", probe.toString(), temporary.toString(), mode);
    SandboxExecResult result = TestProcesses.run(command);
    assertThat(result.output())
        .doesNotContain("Traceback");
    assertThat(result.exitCode())
        .isZero();
  }

  @Test
  void setsidChildrenKeepInheritedTerminalDescriptorsAfterLauncherDeath() throws Exception {
    exerciseInheritedTerminal("escape");
  }

  private void exerciseInheritedTerminal(String mode) throws Exception {
    Path probe = copy("terminal-probe.py");
    Path harness = copy("terminal-harness.py");
    String classpath = monitorClasspath(mode);
    mode = mode.equals("resumer-late") ? "suspend" : mode;
    List<String> command = new ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I", harness.toString(),
        temporary.toString(), mode, Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(),
        "--enable-native-access=ALL-UNNAMED", "-cp", classpath, SessionSocketTerminalMain.class.getName(), temporary.toString(), mode));
    if (mode.startsWith("vim")) {
      command.addAll(List.of("/usr/bin/vim", "-u", "NONE", "-i", "NONE", "-n", "document"));
    } else if (mode.equals("less")) {
      command.addAll(List.of("/usr/bin/less", "-+F", "document"));
    } else {
      command.addAll(List.of("/opt/homebrew/bin/python3", "-I", probe.toString(), temporary.toString(),
          mode.equals("kill") ? "close" : mode.equals("bg-suspend") || mode.endsWith("-stopped") ? "suspend" : mode));
    }
    SandboxExecResult result = TestProcesses.run(command);
    System.out.println(result.output());
    if (Files.exists(temporary.resolve("resumer-owner"))) {
      System.out.println("resumer-owner=" + Files.readString(temporary.resolve("resumer-owner")));
    }
    assertThat(result.exitCode())
        .isZero();
    if (mode.equals("escape")) {
      assertThat(Files.readString(temporary.resolve("survivors")))
          .contains("\"descendant.pid\": true", "\"payload.pid\": false");
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("ESCAPED_WRITE");
      assertThat(result.output())
          .contains("ESCAPED_TERMINAL_OUTPUT");
    } else {
      assertThat(Files.readString(temporary.resolve("survivors")))
          .doesNotContain("true");
    }
    if (mode.equals("close") || mode.equals("kill") || mode.equals("escape")) {
      assertThat(temporary.resolve("descendant.pid"))
          .exists();
    }
    if (!mode.equals("kill") && !mode.equals("escape")) {
      assertThat(withoutPendingInput(Files.readString(temporary.resolve("after"))))
          .isEqualTo(withoutPendingInput(Files.readString(temporary.resolve("before"))));
    }
    if (mode.equals("background-fg")) {
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("READY", "KEY", "DONE");
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[0]");
    }
    if (mode.equals("background")) {
      String events = Files.readString(temporary.resolve("events"));
      var groups = java.util.regex.Pattern.compile("\"pgid\": (\\d+), \"sid\": \\d+, \"fg\": (\\d+)")
          .matcher(events);
      assertThat(groups.find())
          .isTrue();
      assertThat(groups.group(1))
          .isNotEqualTo(groups.group(2));
    } else if (mode.equals("suspend") || mode.equals("bg-suspend") || mode.equals("vim-suspend")) {
      assertThat(withoutPendingInput(Files.readString(temporary.resolve("paused"))))
          .isEqualTo(withoutPendingInput(Files.readString(temporary.resolve("before"))));
      if (mode.equals("bg-suspend")) {
        assertThat(temporary.resolve("bg-kept-stopped"))
            .exists();
      }
      if (mode.equals("suspend") || mode.equals("bg-suspend")) {
        assertThat(Files.readString(temporary.resolve("events")))
            .contains("CONT", "KEY");
      }
    } else if (mode.equals("resize")) {
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("WINCH", "117", "43");
    } else if (mode.equals("interrupt")) {
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[130]");
    } else if (mode.equals("quit")) {
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[131]");
    } else if (mode.equals("read")) {
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("KEY", "71");
    }
    if (mode.startsWith("vim")) {
      assertThat(result.output())
          .contains("[?1049h");
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[0]");
    }
    if (mode.equals("kernel")) {
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("HELPER_SIGNAL", "JOIN_LAUNCHER_GROUP", "SET_FOREGROUND", "SIGNAL_JOINED_GROUP");
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[0]");
    } else if (mode.equals("after-exit")) {
      assertThat(Files.readString(temporary.resolve("jvm-key")))
          .isEqualTo(Integer.toString('k'));
    } else if (mode.equals("guard")) {
      assertThat(Files.readString(temporary.resolve("diagnostics")))
          .contains("control-plane port", "non-loopback address");
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("GUARD_BOUND")
          .doesNotContain("GUARD_UNEXPECTED_CONTINUE");
    } else if (mode.equals("fork-limit")) {
      assertThat(Files.readString(temporary.resolve("fork-refused")))
          .isEqualTo("35");
      assertThat(temporary.resolve("fork-jvm-progress"))
          .exists();
      assertThat(result.output())
          .contains("Stop pass-through refused because resumer fork failed");
    }
    for (String name : List.of("payload.pid", "descendant.pid")) {
      if (Files.exists(temporary.resolve(name))) {
        long pid = Long.parseLong(Files.readString(temporary.resolve(name)));
        assertThat(ProcessHandle.of(pid)
            .map(ProcessHandle::isAlive)
            .orElse(false))
            .isFalse();
      }
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"read", "interrupt", "quit", "resize", "close", "vim", "less", "kernel", "wait-all", "orphan-hup",
      "quick-exit", "inode-mismatch", "anchor-ended", "helper-hup"})
  void anEmbedderPtyKeepsThePayloadAsSessionLeaderAndRestoresItsModes(String mode) throws Exception {
    Path probe = copy("terminal-probe.py");
    copy("embedded-runner.py");
    List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "--enable-native-access=ALL-UNNAMED", "-cp", monitorClasspath(mode),
        SessionSocketTerminalMain.class.getName(), temporary.toString(),
        "embedded-" + mode));
    command.addAll(mode.equals("quick-exit") ? List.of("/usr/bin/true") : mode.equals("vim") || mode.equals("less")
        ? mode.equals("vim") ? List.of("/usr/bin/vim", "-u", "NONE", "-i", "NONE", "-n", "document")
            : List.of("/usr/bin/less", "-+F", "document")
        : List.of("/opt/homebrew/bin/python3", "-I", probe.toString(), temporary.toString(),
            mode.equals("helper-hup") ? "anchor-ended" : mode.replace("-pipe", "")));
    SandboxExecResult result = TestProcesses.run(command);
    System.out.println(result.output());
    System.out.println(Files.readString(temporary.resolve("embedded-runner.log")));
    assertThat(result.exitCode())
        .isZero();
    if (mode.equals("kernel")) {
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("HELPER_SIGNAL", "anchor", "JOIN_LAUNCHER_GROUP", "SET_FOREGROUND", "SIGNAL_JOINED_GROUP");
      assertThat(Files.readString(temporary.resolve("status")))
          .isEqualTo("Optional[0]");
    } else if (mode.equals("wait-all")) {
      assertThat(Files.readString(temporary.resolve("events")))
          .contains("WAIT_ALL", "pending");
    } else if (mode.equals("anchor-ended")) {
      assertThat(temporary.resolve("anchor-ended"))
          .exists();
      assertThat(temporary.resolve("group-kill-spy"))
          .doesNotExist();
    } else if (mode.equals("helper-hup")) {
      assertThat(temporary.resolve("helper-hup-ignored"))
          .exists();
    } else if (mode.equals("inode-mismatch")) {
      assertThat(temporary.resolve("identity-refused"))
          .exists();
      assertThat(temporary.resolve("modes-restored"))
          .doesNotExist();
    } else if (mode.equals("orphan-hup")) {
      long pid = Long.parseLong(Files.readString(temporary.resolve("descendant.pid")));
      var child = ProcessHandle.of(pid);
      try {
        assertThat(child.map(ProcessHandle::isAlive)
        .orElse(false))
            .isFalse();
      } finally {
        child.filter(handle -> handle.info()
        .arguments()
        .map(arguments -> java.util.Arrays.asList(arguments)
            .contains(temporary.toString()))
        .orElse(false))
            .ifPresent(ProcessHandle::destroyForcibly);
      }
    }
    SandboxExecResult modes = TestProcesses.run(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        """
        import json,pathlib,sys,termios
        root=pathlib.Path(sys.argv[1])
        before_file=root/'embedded-before'
        before=json.loads(before_file.read_text())
        after_file=root/'embedded-after'
        after=json.loads(after_file.read_text())
        before[3] &= ~termios.PENDIN
        after[3] &= ~termios.PENDIN
        if sys.argv[2] != 'inode-mismatch':assert before == after,(before,after)
        events_file=root/'events'
        if events_file.exists():
            events=events_file.read_text()
            opened=json.loads(events.splitlines()[0])
            assert opened['pid'] == opened['pgid'] == opened['sid'] == opened['fg'],opened
            pid_file=root/'payload.pid'
            assert int(pid_file.read_text()) == opened['pid']
        """, temporary.toString(), mode));
    assertThat(modes.exitCode())
        .isZero();
  }

  private String monitorClasspath(String mode) throws Exception {
    String classpath = System.getProperty("java.class.path");
    if (!List.of("fork-limit", "inode-mismatch", "anchor-ended", "resumer-late")
        .contains(mode)) {
      return classpath;
    }
    String monitor;
    try (var source = MacOsProcessGroup.class.getResourceAsStream("macos-session-monitor.pl")) {
      monitor = new String(source.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
    }
    if (mode.equals("resumer-late")) {
      String foreground = perlPath(temporary.resolve("fg-foreground-observed"));
      String proof = perlPath(temporary.resolve("resumer-owner"));
      String gate =
          """
                  my $gate_deadline = Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 2;
                  until (-e '%s') {
                    die 'Foreground test gate timed out' if Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) >= $gate_deadline;
                    select(undef, undef, undef, .001);
                  }
                  my $owner_before_poll = POSIX::tcgetpgrp(fileno($tty));
                  open(my $proof, '>', '%s') or die $!;
                  print $proof $owner_before_poll == $launcher_group ? 'launcher' : 'other'; close($proof);
                  my $kind = 'N';
          """.formatted(foreground, proof);
      monitor = monitor.replace("        my $kind = 'N';", gate);
    } else if (mode.equals("fork-limit")) {
      String proof = perlPath(temporary.resolve("fork-refused"));
      monitor = monitor.replace("      $resumer = fork();", "      my $limits = pack('Q2', 1, 1); "
          + "syscall(195, 7, $limits) == 0 or die 'Cannot set monitor process limit';\n      $resumer = fork();");
      monitor = monitor.replace("if (!defined($resumer)) {", "if (!defined($resumer)) {\n"
          + "        my $fork_errno = 0+$!; open(my $proof, '>', '" + proof + "') or die $!; "
          + "print $proof $fork_errno; close($proof); $! = $fork_errno;\n");
    } else if (mode.equals("inode-mismatch")) {
      monitor = monitor.replace("$device_identity = join(':', @identity[0, 1, 6]);",
          "$device_identity = 'test-mismatch:' . join(':', @identity[0, 1, 6]);");
      monitor = monitor.replace("my @identity = stat($restore);",
          "my @identity = stat($restore); if (join(':', @identity[0, 1, 6]) ne $device_identity) { "
              + "open(my $proof, '>', '" + perlPath(temporary.resolve("identity-refused")) + "') or die $!; close($proof); }");
      monitor = monitor.replace("my $restored = $modes->setattr", "open(my $proof, '>', '"
          + perlPath(temporary.resolve("modes-restored")) + "') or die $!; close($proof); my $restored = $modes->setattr");
    } else {
      String spy =
          """
          BEGIN {
            *CORE::GLOBAL::kill = sub {
              if (@_ == 2 && $_[0] eq 'KILL' && $_[1] < 0) {
                open(my $out, '>>', '%s') or die $!;
                print $out "GROUP_KILL\\n"; close($out);
              }
              return CORE::kill(shift(@_), @_);
            };
          }
          """.formatted(perlPath(temporary.resolve("group-kill-spy")));
      monitor = spy + monitor.replace("$ended = 1;", "$ended = 1; if ($embedded) { "
          + "open(my $proof, '>', '" + perlPath(temporary.resolve("anchor-ended")) + "') or die $!; close($proof); }");
    }
    Path override = temporary.resolve("monitor-override/dev/marcinromanowski/warden/core/macos-session-monitor.pl");
    Files.createDirectories(override.getParent());
    Files.writeString(override, monitor);
    return temporary.resolve("monitor-override") + java.io.File.pathSeparator + classpath;
  }

  private static String perlPath(Path path) {
    return path.toString()
        .replace("\\", "\\\\")
        .replace("'", "\\'");
  }

  private static String withoutPendingInput(String modes) {
    var flags = java.util.regex.Pattern.compile("lflag=([0-9a-f]+)")
        .matcher(modes);
    if (!flags.find()) {
      throw new IllegalStateException("Missing terminal local flags: " + modes);
    }
    long configuration = Long.parseLong(flags.group(1), 16) & ~0x20000000L;
    return flags.replaceFirst("lflag=" + Long.toHexString(configuration));
  }

  private Path copy(String name) throws Exception {
    Path destination = temporary.resolve(name);
    try (var input = getClass()
        .getResourceAsStream("/unix-sockets/" + name)) {
      Files.copy(input, destination);
    }
    return destination;
  }
}
