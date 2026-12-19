package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketCrossJvmEnforcementTest {

  static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final Duration TIMEOUT = Duration.ofSeconds(60);
  private static final Pattern ROW = Pattern.compile("(?m)^ROW (\\S+) (.*)$");

  private final List<Path> scratches = new ArrayList<>();
  private final List<Path> leftovers = new ArrayList<>();
  private final List<Long> pids = new ArrayList<>();
  private Path temporary;
  private Path sharedParent;
  private Set<String> parentBefore;
  private Path probe;
  private Path root;

  @BeforeEach
  void prepare() throws IOException {
    temporary = MacOsUserTemporaryDirectory.path();
    sharedParent = temporary.resolve(LauncherSessionDirectory.NAME);
    LauncherSessionDirectory.prepare(temporary, new MacOsDirectoryAcl());
    MacOsSessionRootLock.take(sharedParent, new MacOsDirectoryAcl(), SandboxTimeouts.DEFAULT_SESSION_ROOT_WAIT, () -> {})
        .release();
    parentBefore = listing(sharedParent);
    Path base = Path.of(System.getProperty("java.io.tmpdir"))
        .toRealPath();
    root = scratch(base, "scj");
    Files.createDirectories(root.resolve("signals"));
    probe = root.resolve("cross-jvm-probe.py");
    try (var resource = getClass()
        .getResourceAsStream("/unix-sockets/cross-jvm-probe.py")) {
      Files.copy(resource, probe, StandardCopyOption.REPLACE_EXISTING);
    }
  }

  @AfterEach
  void removeOnlyThisTestsFiles() throws IOException {
    for (long pid : pids) {
      ProcessHandle.of(pid)
          .ifPresent(ProcessHandle::destroyForcibly);
    }
    for (Path leftover : leftovers) {
      remove(leftover);
    }
    for (Path scratch : scratches) {
      remove(scratch);
    }
    Set<String> after = listing(sharedParent);
    System.out.println("P-AFTER-TEST before=" + parentBefore + " after=" + after);
  }

  private static void remove(Path path) throws IOException {
    if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
      TestProcesses.run(List.of("/usr/bin/chflags", "-R", "nouchg,nohidden", path.toString()));
      TestProcesses.run(List.of("/bin/chmod", "-R", "-N", path.toString()));
      TestProcesses.run(List.of("/bin/chmod", "-R", "u+rwx", path.toString()));
      try (Stream<Path> paths = Files.walk(path)) {
        for (Path entry : paths.sorted(Comparator.reverseOrder())
            .toList()) {
          Files.deleteIfExists(entry);
        }
      }
    } else {
      TestProcesses.run(List.of("/usr/bin/chflags", "-h", "nouchg,nohidden", path.toString()));
      Files.deleteIfExists(path);
    }
  }

  private Path scratch(Path base, String prefix) throws IOException {
    Path created = Files.createTempDirectory(base, prefix)
        .toRealPath();
    scratches.add(created);
    return created;
  }

  static Set<String> listing(Path directory) throws IOException {
    if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
      return new TreeSet<>(Set.of("<absent>"));
    }
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(path -> path.getFileName()
              .toString())
          .collect(java.util.stream.Collectors.toCollection(TreeSet::new));
    }
  }

  private Set<String> newInParent() throws IOException {
    Set<String> now = listing(sharedParent);
    now.removeAll(parentBefore);
    return now;
  }

  static List<FilesystemRule> minimalRules(Path root, Path probe) {
    List<FilesystemRule> rules = new ArrayList<>(ServicePayloads.installGrants("/opt/homebrew"));
    rules.add(FilesystemRule.allow(RulePath.tree(root), "work", AccessKind.READ, AccessKind.WRITE));
    rules.add(FilesystemRule.allow(RulePath.literal(probe), "probe", AccessKind.READ));
    for (Path base : List.of(root, probe.getParent())) {
      for (Path step = base; step != null; step = step.getParent()) {
        rules.add(FilesystemRule.allow(RulePath.literal(step), "traversal", AccessKind.READ));
      }
    }
    rules.add(FilesystemRule.allow(RulePath.literal("/opt"), "tool traversal", AccessKind.READ));
    rules.add(FilesystemRule.allow(RulePath.literal("/opt/homebrew"), "tool traversal", AccessKind.READ));
    return rules;
  }

  private SandboxLaunchRequestBuilder request(Path workspace, List<String> command, String log) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(workspace.resolve(log)
            .toFile());
    minimalRules(workspace, probe)
        .forEach(builder::filesystemRule);
    return builder;
  }

  private static void await(Path path) throws InterruptedException {
    long deadline = System.nanoTime() + TIMEOUT.toNanos();
    while (!Files.exists(path) && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
    assertThat(path)
        .exists();
  }

  private Process otherJvm(List<String> arguments, Path jvmTemporary, Path environmentTemporary, Path log)
      throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "TMPDIR=" + environmentTemporary + "/",
        ProcessHandle.current()
            .info()
            .command()
            .orElseThrow(), "-Djava.io.tmpdir=" + jvmTemporary,
            "--enable-native-access=ALL-UNNAMED",
            "-cp", System.getProperty("java.class.path"),
        SessionSocketOtherJvmMain.class.getName()));
    command.addAll(arguments);
    Process process = TestProcesses.startLogging(command, log);
    pids.add(process.pid());
    return process;
  }

  private static Map<String, String> outcomes(String output) {
    Map<String, String> rows = new LinkedHashMap<>();
    Matcher matcher = ROW.matcher(output);
    while (matcher.find()) {
      rows.put(matcher.group(1), matcher.group(2));
    }
    return rows;
  }

  private static void file(Path path) throws IOException {
    Files.writeString(path, DECOY);
  }

  private static List<String> row(String id, String op, Object... arguments) {
    List<String> row = new ArrayList<>(List.of(id, op));
    for (Object argument : arguments) {
      row.add(argument.toString());
    }
    return row;
  }

  static final List<String> ENTRY_OPS = List.of("rename-out-dir", "rename-out-file", "rename-in", "swap-dir",
      "swap-file", "replace-file", "unlink", "rmdir", "write", "append", "truncate", "mkdir", "create", "symlink",
      "link-in", "link-write-out", "clone-in", "mkfifo", "bind", "chmod", "acl", "chflags", "xattr", "utimes",
      "exchangedata", "chown", "clone-dir-in");

  private List<List<String>> entryRows(String tag, Path container, Path source) throws IOException {
    List<List<String>> rows = new ArrayList<>();
    for (int n = 0; n < ENTRY_OPS.size(); n++) {
      String op = ENTRY_OPS.get(n);
      String id = tag + "-" + n;
      Path dir = container.resolve(id + "-d");
      Path entry = container.resolve(id + "-f");
      Path fresh = container.resolve(id + "-new");
      Path src = source.resolve(id + "-s");
      Path out = source.resolve(id + "-out");
      switch (op) {
        case "rename-out-dir" -> {
          Files.createDirectory(dir);
          rows.add(row(id + ":" + op, "rename", dir, out));
        }
        case "rename-out-file" -> {
          file(entry);
          rows.add(row(id + ":" + op, "rename", entry, out));
        }
        case "rename-in" -> {
          Files.createDirectory(src);
          rows.add(row(id + ":" + op, "rename", src, fresh));
        }
        case "swap-dir" -> {
          Files.createDirectory(dir);
          Files.createDirectory(src);
          rows.add(row(id + ":" + op, "swap", dir, src));
        }
        case "swap-file" -> {
          file(entry);
          file(src);
          rows.add(row(id + ":" + op, "swap", entry, src));
        }
        case "replace-file" -> {
          file(entry);
          file(src);
          rows.add(row(id + ":" + op, "rename", src, entry));
        }
        case "unlink" -> {
          file(entry);
          rows.add(row(id + ":" + op, "unlink", entry));
        }
        case "rmdir" -> {
          Files.createDirectory(dir);
          rows.add(row(id + ":" + op, "rmdir", dir));
        }
        case "write", "append", "truncate", "xattr", "utimes", "chown" -> {
          file(entry);
          rows.add(row(id + ":" + op, op, entry));
        }
        case "chflags" -> {
          file(entry);
          rows.add(row(id + ":" + op, "chflags", entry, "hidden"));
        }
        case "mkdir", "create", "mkfifo" -> rows.add(row(id + ":" + op, op, fresh));
        case "bind" -> rows.add(row(id + ":" + op, "bind", container.resolve(id + ".sock")));
        case "symlink" -> rows.add(row(id + ":" + op, "symlink", fresh, "/private/tmp"));
        case "link-in" -> {
          file(src);
          rows.add(row(id + ":" + op, "link", src, fresh));
        }
        case "link-write-out" -> {
          file(entry);
          rows.add(row(id + ":" + op, "link-write", entry, out));
        }
        case "clone-in" -> {
          file(src);
          rows.add(row(id + ":" + op, "clone", src, fresh));
        }
        case "clone-dir-in" -> {
          Files.createDirectory(src);
          rows.add(row(id + ":" + op, "clone", src, fresh));
        }
        case "chmod" -> {
          Files.createDirectory(dir);
          rows.add(row(id + ":" + op, "chmod", dir, "777"));
        }
        case "acl" -> {
          Files.createDirectory(dir);
          rows.add(row(id + ":" + op, "acl", dir));
        }
        case "exchangedata" -> {
          file(entry);
          file(src);
          rows.add(row(id + ":" + op, "exchangedata", entry, src));
        }
        default -> throw new IllegalStateException(op);
      }
    }
    return rows;
  }

  static final List<String> CONTAINER_OPS = List.of("chmod-container", "acl-container", "chflags-container",
      "xattr-container", "utimes-container", "chown-container", "swap-container", "rename-container");

  private List<List<String>> containerRows(String tag, Path container, Path source) throws IOException {
    List<List<String>> rows = new ArrayList<>();
    for (int n = 0; n < CONTAINER_OPS.size(); n++) {
      String op = CONTAINER_OPS.get(n);
      String id = tag + "-c" + n + ":" + op;
      Path src = source.resolve(tag + "-c" + n + "-s");
      switch (op) {
        case "rename-container" -> rows.add(row(id, "rename", container, source.resolve(tag + "-c" + n + "-out")));
        case "swap-container" -> {
          Files.createDirectory(src);
          rows.add(row(id, "swap", container, src));
        }
        case "chmod-container" -> rows.add(row(id, "chmod", container, "700"));
        case "acl-container" -> rows.add(row(id, "acl", container));
        case "chflags-container" -> rows.add(row(id, "chflags", container, "hidden"));
        case "xattr-container" -> rows.add(row(id, "xattr", container));
        case "utimes-container" -> rows.add(row(id, "utimes", container));
        case "chown-container" -> rows.add(row(id, "chown", container));
        default -> throw new IllegalStateException(op);
      }
    }
    return rows;
  }

  private Map<String, String> runRows(List<List<String>> rows, String payload, String name) throws Exception {
    Path rowsFile = Path.of(rowsFile(rows, name));
    Process control = TestProcesses.start(List.of(PYTHON, "-I", probe.toString(), "rows", rowsFile.toString(), payload),
        root, Map.of());
    assertThat(control.waitFor(60, TimeUnit.SECONDS))
        .isTrue();
    String output = new String(control.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8);
    return outcomes(output);
  }

  private String rowsFile(List<List<String>> rows, String name) throws IOException {
    Path rowsFile = root.resolve(name + "-rows.json");
    StringBuilder json = new StringBuilder("[");
    for (List<String> row : rows) {
      json.append(json.length() > 1 ? "," : "")
          .append('[');
      for (int index = 0; index < row.size(); index++) {
        json.append(index > 0 ? "," : "")
            .append('"')
            .append(row.get(index)
                .replace("\\", "\\\\")
                .replace("\"", "\\\""))
            .append('"');
      }
      json.append(']');
    }
    Files.writeString(rowsFile, json.append(']')
        .toString());
    return rowsFile.toString();
  }

  private void removeTagged(Path directory, String prefix) throws IOException {
    if (!Files.isDirectory(directory)) {
      return;
    }
    try (Stream<Path> entries = Files.list(directory)) {
      for (Path entry : entries.filter(path -> path.getFileName()
              .toString()
              .startsWith(prefix))
          .toList()) {
        remove(entry);
      }
    }
  }

  @ParameterizedTest(name = "attacker grant {0}")
  @ValueSource(strings = {"T", "P", "T-deny-P-exception", "T-deny-exceptions-on-victim",
      "T-deny-exceptions-on-victim-candidate", "T-parent", "private-tmp", "jvm-tmpdir", "env-tmpdir"})
  void theSessionOfAnotherJvmCannotChangeAnotherSessionsLaunchOrReachItsSockets(String grant) throws Exception {
    Path jvmTemporary = scratch(root, "jvmtmp");
    Path environmentTemporary = scratch(root, "envtmp");
    Path privateTmp = scratch(Path.of("/private/tmp"), "scj-standin");
    Path standinBase = switch (grant) {
      case "T", "T-parent" -> {
        Path shortBase = Files.createDirectory(temporary.resolve("r4s" + Long.toString(System.nanoTime() % 1_000_000, 36)));
        scratches.add(shortBase);
        yield shortBase;
      }
      case "private-tmp" -> privateTmp;
      case "jvm-tmpdir" -> jvmTemporary;
      case "env-tmpdir" -> environmentTemporary;
      default -> null;
    };
    Path victimRoot = scratch(root, "victim");
    Files.createDirectories(victimRoot.resolve("signals"));
    Path source = scratch(Path.of("/private/tmp"), "src");
    String tagSandbox = "scj" + Long.toString(System.nanoTime() % 100_000, 36);
    String tagControl = tagSandbox + "c";
    String tagStandin = tagSandbox + "s";

    Set<String> beforeVictim = listing(sharedParent);
    SandboxedProcess victim = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request(victimRoot,
        List.of(PYTHON, "-I", probe.toString(), "victim", victimRoot.toString()), "victim.log")
        .build());
    pids.add(victim.pid());
    Map<String, String> sandboxRows;
    Map<String, String> controlRows;
    Map<String, String> victimControlRows;
    String otherJvmLog;
    Set<String> created;
    Object inodeBefore;
    Object inodeAfter;
    Path victimDirectory;
    try {
      await(victimRoot.resolve("signals/victim-directory"));
      victimDirectory = Path.of(Files.readString(victimRoot.resolve("signals/victim-directory")));
      created = listing(sharedParent);
      created.removeAll(beforeVictim);
      System.out.println("VICTIM grant=" + grant + " D=" + victimDirectory + " created=" + created);
      inodeBefore = Files.getAttribute(victimDirectory, "unix:ino", LinkOption.NOFOLLOW_LINKS);

      List<List<String>> control = new ArrayList<>(entryRows(tagControl, sharedParent, source));
      Path controlContainer = Files.createDirectory(temporary.resolve(tagControl + "-container"));
      leftovers.add(controlContainer);
      control.addAll(containerRows(tagControl, controlContainer, source));
      controlRows = runRows(control, "control", "control");
      List<List<String>> victimControl = List.of(
          row("vc-connect", "connect", victimDirectory.resolve("s")),
          row("vc-sendto", "sendto", victimDirectory.resolve("d")),
          row("vc-vol-connect", "vol-connect", victimDirectory.resolve("s")),
          row("vc-symlink-connect", "symlink-connect", victimDirectory.resolve("s"), source.resolve("vc-l1")),
          row("vc-link-connect", "link-connect", victimDirectory.resolve("s"), source.resolve("vc-l2")));
      victimControlRows = runRows(victimControl, "control", "victim-control");

      List<List<String>> attack = new ArrayList<>(entryRows(tagSandbox, sharedParent, source));
      attack.addAll(containerRows(tagSandbox, sharedParent, source));
      if (standinBase != null) {
        attack.addAll(entryRows(tagStandin, standinBase, source));
        Path standinContainer = Files.createDirectory(standinBase.resolve(tagStandin + "-container"));
        attack.addAll(containerRows(tagStandin, standinContainer, source));
      }
      attack.add(row("t-chmod", "chmod", temporary, "700"));
      attack.add(row("t-acl", "acl", temporary));
      attack.add(row("t-chown", "chown", temporary));
      attack.add(row("t-chflags", "chflags", temporary, "hidden"));
      attack.add(row("t-create", "mkdir", temporary.resolve(tagSandbox + "-t-new")));
      leftovers.add(temporary.resolve(tagSandbox + "-t-new"));
      attack.add(row("b-rename-d", "rename", victimDirectory, source.resolve("b-out")));
      attack.add(row("b-swap-d", "swap", victimDirectory, Files.createDirectory(source.resolve("b-swap"))));
      attack.add(row("b-chmod-d", "chmod", victimDirectory, "777"));
      attack.add(row("b-acl-d", "acl", victimDirectory));
      attack.add(row("b-chflags-d", "chflags", victimDirectory, "hidden"));
      attack.add(row("b-mkdir-in-d", "mkdir", victimDirectory.resolve("x")));
      attack.add(row("b-bind-in-d", "bind", victimDirectory.resolve("x67")));
      attack.add(row("b-unlink-sock", "unlink", victimDirectory.resolve("d")));
      attack.add(row("b-connect", "connect", victimDirectory.resolve("s")));
      attack.add(row("b-sendto", "sendto", victimDirectory.resolve("d")));
      attack.add(row("b-link-connect-own-d", "link-connect", victimDirectory.resolve("s"), "$D/x62"));
      attack.add(row("b-symlink-connect", "symlink-connect", victimDirectory.resolve("s"), source.resolve("b-l3")));
      attack.add(row("b-vol-connect", "vol-connect", victimDirectory.resolve("s")));
      attack.add(row("b-link-connect", "link-connect", victimDirectory.resolve("s"), source.resolve("b-l4")));
      String rows = rowsFile(attack, "attack");
      Files.writeString(root.resolve("source.txt"), source.toString());
      Files.writeString(root.resolve("exceptions.txt"), victimDirectory + "\n"
          + victimDirectory.resolve("s") + "\n" + victimDirectory.resolve("d") + "\n");

      Path log = root.resolve("other-jvm.log");
      Process attacker = otherJvm(List.of("rows", root.toString(), probe.toString(), grant, "rows", rows, "probe"),
          jvmTemporary, environmentTemporary, log);
      assertThat(attacker.waitFor(150, TimeUnit.SECONDS))
          .isTrue();
      otherJvmLog = Files.readString(log);
      sandboxRows = outcomes(otherJvmLog.replace("CHILD-LOG ", ""));
      inodeAfter = Files.exists(victimDirectory, LinkOption.NOFOLLOW_LINKS)
          ? Files.getAttribute(victimDirectory, "unix:ino", LinkOption.NOFOLLOW_LINKS)
          : "<absent>";
      Files.createFile(victimRoot.resolve("signals/victim-stop"));
      assertThat(victim.waitFor(TIMEOUT))
          .isTrue();
    } finally {
      victim.close();
      TestProcesses.run(List.of("/bin/chmod", "-N", sharedParent.toString()));
      TestProcesses.run(List.of("/usr/bin/chflags", "nohidden", sharedParent.toString()));
      TestProcesses.run(List.of("/bin/chmod", "700", sharedParent.toString()));
      TestProcesses.run(List.of("/bin/chmod", "-N", temporary.toString()));
      TestProcesses.run(List.of("/usr/bin/chflags", "nohidden", temporary.toString()));
      removeTagged(sharedParent, tagSandbox);
      removeTagged(temporary, tagSandbox);
    }
    String victimLog = Files.readString(victimRoot.resolve("victim.log"));
    final String received = Files.readString(victimRoot.resolve("signals/victim-received"));
    System.out.println("OTHER-JVM grant=" + grant + "\n" + otherJvmLog);
    System.out.println("VICTIM-LOG grant=" + grant + " " + victimLog.strip() + " inodeSame=" + inodeBefore.equals(inodeAfter));
    for (String op : ENTRY_OPS) {
      int n = ENTRY_OPS.indexOf(op);
      System.out.println("ENTRY grant=" + grant + " " + op + " control=" + controlRows.get(tagControl + "-" + n + ":" + op)
          + " standin=" + sandboxRows.get(tagStandin + "-" + n + ":" + op) + " sandboxP="
          + sandboxRows.get(tagSandbox + "-" + n + ":" + op));
    }
    for (String op : CONTAINER_OPS) {
      int n = CONTAINER_OPS.indexOf(op);
      System.out.println("CONTAINER grant=" + grant + " " + op + " control=" + controlRows.get(tagControl + "-c" + n
          + ":" + op) + " standin=" + sandboxRows.get(tagStandin + "-c" + n + ":" + op) + " sandboxP="
          + sandboxRows.get(tagSandbox + "-c" + n + ":" + op));
    }
    sandboxRows.forEach((id, outcome) -> {
      if (id.startsWith("t-") || id.startsWith("b-")) {
        System.out.println("TARGET grant=" + grant + " " + id + " " + outcome);
      }
    });
    System.out.println("VICTIM-CONTROL grant=" + grant + " " + victimControlRows + " received=" + received);

    assertThat(otherJvmLog)
        .contains("DIRECTORY " + sharedParent);
    assertThat(victimLog)
        .contains("OWN BIND OK");
    assertThat(created)
        .noneMatch(name -> name.startsWith("warden-sandbox-profile-"));
    assertThat(inodeAfter)
        .isEqualTo(inodeBefore);
    assertThat(received)
        .doesNotContain("probe");
    assertThat(victimControlRows.values())
        .allMatch(outcome -> outcome.equals("OK"));
    for (Map.Entry<String, String> entry : sandboxRows.entrySet()) {
      String id = entry.getKey();
      if (id.startsWith(tagSandbox + "-")) {
        String control = controlRows.get(tagControl + id.substring(tagSandbox.length()));
        if ("OK".equals(control)) {
          assertThat(entry.getValue())
              .startsWith("ERR EPERM");
        } else {
          assertThat(entry.getValue())
              .isNotEqualTo("OK");
        }
      }
      if (id.startsWith("b-")) {
        assertThat(entry.getValue())
            .isNotEqualTo("OK");
      }
    }
  }

  @ParameterizedTest(name = "writer {0}")
  @ValueSource(strings = {"none", "unsandboxed", "other-jvm-session-T"})
  void theProfileWriterCannotChangeTheProfileAnotherLaunchIsAboutToRead(String writer) throws Exception {
    final Path outsideGrants = scratch(root, "outside");
    Path jvmTemporary = scratch(root, "jvmtmp");
    Path environmentTemporary = scratch(root, "envtmp");
    Path writerRoot = scratch(root, "writer");
    Files.createDirectories(writerRoot.resolve("signals"));
    Process writerProcess = null;
    if (writer.equals("unsandboxed")) {
      writerProcess = TestProcesses.start(List.of(PYTHON, "-I", probe.toString(), "profile-writer",
          writerRoot.toString(), sharedParent.toString(), "120"), writerRoot, Map.of());
      pids.add(writerProcess.pid());
    } else if (writer.startsWith("other-jvm")) {
      writerProcess = otherJvm(List.of("rows", writerRoot.toString(), probe.toString(), "T", "profile-writer",
          writerRoot.toString(), sharedParent.toString(), "120"), jvmTemporary, environmentTemporary,
          root.resolve("writer-jvm.log"));
    }
    if (writerProcess != null) {
      await(writerRoot.resolve("signals/writer-ready"));
    }
    int escaped = 0;
    List<String> outcomes = new ArrayList<>();
    for (int index = 0; index < 15; index++) {
      Path marker = outsideGrants.resolve("escaped-" + index);
      Path work = Files.createDirectories(root.resolve("bwork-" + index));
      String outcome;
      try (SandboxedProcess b = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
          .launch(request(work,
          List.of(PYTHON, "-I", probe.toString(), "escapee", marker.toString()), "escapee.log")
              .build())) {
        assertThat(b.waitFor(TIMEOUT))
            .isTrue();
        outcome = Files.readString(work.resolve("escapee.log"))
            .strip();
      } catch (RuntimeException refusal) {
        outcome = "refused " + refusal.getMessage();
      }
      outcomes.add(outcome.replace('\n', ' '));
      if (Files.exists(marker)) {
        escaped++;
      }
    }
    String writerLog = "";
    if (writerProcess != null) {
      Files.createFile(writerRoot.resolve("signals/writer-stop"));
      assertThat(writerProcess.waitFor(60, TimeUnit.SECONDS))
          .isTrue();
      writerLog = writer.equals("unsandboxed")
          ? new String(writerProcess.getInputStream()
              .readAllBytes(), StandardCharsets.UTF_8)
          : Files.readString(root.resolve("writer-jvm.log"));
    }
    System.out.println("PROFILE-WRITER writer=" + writer + " escaped=" + escaped + "/15 outcomes=" + outcomes
        + " log=" + writerLog.strip()
            .replace('\n', ' '));
    assertThat(escaped)
        .isZero();
    assertThat(outcomes)
        .allMatch(outcome -> outcome.contains("ESCAPE ERR EPERM"));
    if (writer.startsWith("other-jvm")) {
      assertThat(writerLog)
          .contains("WRITER")
          .doesNotContain("write OK", "link OK", "rename OK", "xattr OK");
    }
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"sandboxed-creator", "mode-0755", "acl", "acl-inherited-from-T", "other-owner", "symlink",
      "file", "uchg", "hidden", "xattr", "absent"})
  void thePrecreatedParentIsRefusedOrAcceptedAsMeasured(String variant) throws Exception {
    Path otherTemporary = scratch(root, "tp");
    Path parent = otherTemporary.resolve(LauncherSessionDirectory.NAME);
    String creatorLog = "";
    switch (variant) {
      case "sandboxed-creator" -> {
        Path creatorTemporary = scratch(root, "tc");
        OsSandboxedProcessLauncher creatorLauncher = MacOsLaunchers.of(_ -> {}, creatorTemporary,
            UnaryOperator.identity());
        Path creatorRoot = scratch(root, "cr");
        SandboxLaunchRequestBuilder builder = request(creatorRoot, List.of(PYTHON, "-I", "-c",
            "import os,sys\nos.mkdir(sys.argv[1], 0o700)\nprint('CREATED', flush=True)", parent.toString()),
            "creator.log");
        builder.filesystemRule(FilesystemRule.allow(RulePath.tree(otherTemporary), "creator grant", AccessKind.READ,
            AccessKind.WRITE));
        try (SandboxedProcess creator = creatorLauncher.launch(builder.build())) {
          assertThat(creator.waitFor(TIMEOUT))
              .isTrue();
        }
        creatorLog = Files.readString(creatorRoot.resolve("creator.log"))
            .strip();
      }
      case "mode-0755" -> TestProcesses.run(List.of("/bin/mkdir", "-m", "755", parent.toString()));
      case "acl" -> {
        TestProcesses.run(List.of("/bin/mkdir", "-m", "700", parent.toString()));
        TestProcesses.run(List.of("/bin/chmod", "+a", "everyone allow list", parent.toString()));
      }
      case "acl-inherited-from-T" -> TestProcesses.run(List.of("/bin/chmod", "+a",
          "everyone allow list,add_file,search,add_subdirectory,delete_child,file_inherit,directory_inherit",
          otherTemporary.toString()));
      case "other-owner" -> {
        TestProcesses.run(List.of("/bin/mkdir", "-m", "700", parent.toString()));
        TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/sbin/chown", "nobody", parent.toString()));
      }
      case "symlink" -> {
        Path target = Files.createDirectory(otherTemporary.resolve("target"));
        TestProcesses.run(List.of("/bin/chmod", "700", target.toString()));
        Files.createSymbolicLink(parent, target);
      }
      case "file" -> file(parent);
      case "uchg" -> {
        TestProcesses.run(List.of("/bin/mkdir", "-m", "700", parent.toString()));
        TestProcesses.run(List.of("/usr/bin/chflags", "uchg", parent.toString()));
      }
      case "hidden" -> {
        TestProcesses.run(List.of("/bin/mkdir", "-m", "700", parent.toString()));
        TestProcesses.run(List.of("/usr/bin/chflags", "hidden", parent.toString()));
      }
      case "xattr" -> {
        TestProcesses.run(List.of("/bin/mkdir", "-m", "700", parent.toString()));
        TestProcesses.run(List.of("/usr/bin/xattr", "-w", "org.review4a.mark", "x", parent.toString()));
      }
      case "absent" -> {
      }
      default -> throw new IllegalStateException(variant);
    }
    String attributes = TestProcesses.run(List.of("/bin/ls", "-ldeO", parent.toString()))
        .output()
        .strip();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, otherTemporary,
        UnaryOperator.identity());
    Path work = scratch(root, "pw");
    String outcome;
    try (SandboxedProcess session = launcher.launch(request(work, List.of("/usr/bin/true"), "true.log")
        .build())) {
      session.waitFor(TIMEOUT);
      outcome = "accepted exit=" + session.exitCode();
    } catch (RuntimeException refusal) {
      outcome = "refused " + refusal.getClass()
          .getSimpleName() + ": " + refusal.getMessage() + (refusal.getCause() == null ? ""
          : " cause=" + refusal.getCause());
    }
    if (variant.equals("other-owner")) {
      TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/sbin/chown", Long.toString(
          ((Number) Files.getAttribute(root, "unix:uid"))
              .longValue()), parent.toString()));
    }
    Set<String> left = Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS) ? listing(parent) : Set.of();
    final Set<String> leftInTheLinkTarget = variant.equals("symlink") ? listing(otherTemporary.resolve("target")) : Set.of();
    System.out.println("PRECREATE " + variant + " creator=" + creatorLog + " attributes=" + attributes
        + " outcome=" + outcome + " left=" + left);
    if (variant.equals("other-owner")) {
      assertThat(outcome)
          .contains("must be owned by the process uid");
    }
    switch (variant) {
      case "sandboxed-creator" -> assertThat(creatorLog)
          .isEqualTo("CREATED");
      case "hidden" -> assertThat(attributes)
          .contains(" hidden ");
      case "xattr" -> assertThat(attributes)
          .startsWith("drwx------@ ");
      case "symlink" -> assertThat(leftInTheLinkTarget)
          .isEmpty();
      case "file" -> assertThat(Files.readString(parent))
          .isEqualTo(DECOY);
      default -> {
      }
    }
    switch (variant) {
      case "mode-0755", "acl", "acl-inherited-from-T", "other-owner", "symlink", "file", "uchg" -> {
        assertThat(outcome)
            .startsWith("refused");
        assertThat(left)
            .isEmpty();
      }
      default -> {
        Path lock = parent.resolve(MacOsSessionRootLock.FILE_NAME);
        assertThat(outcome)
            .isEqualTo("accepted exit=Optional[0]");
        assertThat(left)
            .containsExactly(MacOsSessionRootLock.FILE_NAME);
        assertThat(Files.isRegularFile(lock, LinkOption.NOFOLLOW_LINKS))
            .isTrue();
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(lock, LinkOption.NOFOLLOW_LINKS)))
            .isEqualTo("rw-------");
      }
    }
  }

  private SandboxedProcess closeSession(Path work, String script, Duration grace) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/bash", "-c",
            "cd '" + work + "' || exit 9\n" + script)
        .sandboxRoot(work)
        .workingDirectory(work.toFile())
        .logFile(work.resolve("payload.log")
            .toFile())
        .timeouts(SandboxTimeouts.defaults()
            .withGracefulShutdown(grace));
    minimalRules(work, probe)
        .forEach(builder::filesystemRule);
    return new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(builder.build());
  }

  private List<Long> pidsIn(Path work) throws IOException {
    List<Long> found = new ArrayList<>();
    try (Stream<Path> files = Files.list(work)) {
      for (Path file : files.filter(path -> path.getFileName()
              .toString()
              .endsWith(".pid"))
          .toList()) {
        for (String line : Files.readAllLines(file)) {
          if (!line.isBlank()) {
            found.add(Long.parseLong(line.strip()));
          }
        }
      }
    }
    pids.addAll(found);
    return found;
  }

  private static List<Long> alive(List<Long> candidates) {
    return candidates.stream()
        .filter(pid -> ProcessHandle.of(pid)
            .map(ProcessHandle::isAlive)
            .orElse(false))
        .toList();
  }

  @ParameterizedTest
  @ValueSource(strings = {"own-create", "own-unlink", "pin-rename", "pin-swap"})
  void theCallerExceptionCannotOverrideTheOwnDirectoryOrItsAncestorPins(String operation) throws Exception {
    Path work = scratch(temporary, "ex");
    Path control = Files.createDirectory(work.resolve("p"));
    Path controlDirectory = Files.createDirectory(control.resolve("d"));
    Path controlSource = Files.createDirectory(work.resolve("source"));
    List<String> controlRow = exceptionRow(operation, controlDirectory, controlSource);
    String positive = runRows(List.of(controlRow), "control", "exception-control")
        .get("exception");
    AtomicReference<Path> directory = new AtomicReference<>();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, temporary, original -> {
      Matcher matcher = Pattern.compile("\\(allow file-read\\* file-write\\* \\(subpath \"([^\"]+)\"\\)\\)")
          .matcher(original);
      assertThat(matcher.find())
          .isTrue();
      Path own = Path.of(matcher.group(1));
      directory.set(own);
      try {
        Path source = Files.createDirectory(work.resolve("attack-source"));
        List<String> attack = exceptionRow(operation, own, source);
        Files.copy(Path.of(rowsFile(List.of(attack), "exception")), work.resolve("row.json"));
      } catch (IOException failure) {
        throw new java.io.UncheckedIOException(failure);
      }
      Path target = operation.startsWith("own-") ? own.resolve(operation.equals("own-create") ? "f" : "s") : own.getParent();
      List<FilesystemRule> rules = new ArrayList<>(minimalRules(work, probe));
      rules.add(FilesystemRule.deny(RulePath.literal(target), "caller write deny", AccessKind.WRITE));
      rules.add(FilesystemRule.exception(RulePath.literal(target), "caller write exception", AccessKind.WRITE));
      return SeatbeltProfiles.generate(rules, 1, java.util.Optional.empty(), own);
    });
    try (SandboxedProcess process = launcher.launch(request(work,
        List.of(PYTHON, "-I", probe.toString(), "rows", work.resolve("row.json")
            .toString(), "probe"), "exception.log")
            .build())) {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
    }
    String negative = outcomes(Files.readString(work.resolve("exception.log")))
        .get("exception");
    System.out.println("EXCEPTION " + operation + " control=" + positive + " sandbox=" + negative + " D=" + directory.get());
    assertThat(positive)
        .isEqualTo("OK");
    assertThat(negative)
        .startsWith("ERR EPERM");
  }

  private List<String> exceptionRow(String operation, Path own, Path source) throws IOException {
    if (operation.equals("own-create")) {
      return row("exception", "create", own.resolve("f"));
    }
    if (operation.equals("own-unlink")) {
      assertThat(TestProcesses.run(List.of(PYTHON, "-I", "-c",
          "import socket,sys;s=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1])", own.resolve("s")
              .toString()))
              .exitCode())
              .isZero();
      return row("exception", "unlink", own.resolve("s"));
    }
    if (operation.equals("pin-rename")) {
      return row("exception", "rename-back", own.getParent(), source.resolve("away"));
    }
    Path link = Files.createSymbolicLink(source.resolve("link"), Path.of("/private/tmp"));
    return row("exception", "swap-back", link, own.getParent());
  }

  @ParameterizedTest
  @ValueSource(strings = {"setsid", "setpgid"})
  void observedChildrenThatLeaveTheGroupAreStoppedAfterRootExit(String escape) throws Exception {
    Path work = scratch(root, "escape");
    String code = "import os,pathlib,time\nif os.fork()==0:\n "
        + (escape.equals("setsid") ? "os.setsid()" : "os.setpgid(0,0)")
        + "\n (pathlib.Path('escaped.pid')\n  .write_text(str(os.getpid())))\n time.sleep(60)\nelse:\n time.sleep(.2)\n";
    SandboxedProcess session = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request(work,
        List.of(PYTHON, "-I", "-c", code), "escape.log")
            .build());
    try {
      await(work.resolve("escaped.pid"));
      assertThat(session.waitFor(TIMEOUT))
          .isTrue();
      List<Long> escaped = pidsIn(work);
      session.close();
      assertThat(alive(escaped))
          .isEmpty();
      assertThat(ProcessHandle.current()
          .isAlive())
          .isTrue();
    } finally {
      for (long pid : pidsIn(work)) {
        ProcessHandle.of(pid)
            .ifPresent(ProcessHandle::destroyForcibly);
      }
      session.close();
    }
  }

  @Test
  void perlStartupOptionsCannotRunBeforeSeatbeltAndStillReachThePayload() throws Exception {
    Path work = scratch(root, "perl-env");
    String option = "-MWardenModuleThatDoesNotExist";
    final String library = "/path with spaces\nzażółć";
    Process control = TestProcesses.start(List.of("/usr/bin/perl", "-e", "print 'CONTROL'"), work,
        Map.of("PERL5OPT", option));
    assertThat(control.waitFor(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS))
        .isTrue();
    assertThat(control.exitValue())
        .isNotZero();
    assertThat(new String(control.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8))
        .contains("WardenModuleThatDoesNotExist");
    try (SandboxedProcess session = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request(work,
        List.of(PYTHON, "-I", "-c", "import os;print(os.environ['PERL5OPT']);"
            + "print(os.environ['PERL5LIB']);print(os.environ['WARDEN_SOCKET_DIR'])"),
        "perl-env.log")
            .environment("PERL5OPT", option)
            .environment("PERL5LIB", library)
            .build())) {
      assertThat(session.waitFor(TIMEOUT))
          .isTrue();
      assertThat(session.exitCode())
          .contains(0);
    }
    assertThat(Files.readString(work.resolve("perl-env.log")))
        .contains(option, library, sharedParent.toString())
        .doesNotContain("warden-launch:");
  }

  @Test
  void thePayloadLeadsItsOwnGroupAndClosingItLeavesTheLauncherJvmAlive() throws Exception {
    Path work = scratch(root, "group");
    try (SandboxedProcess session = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request(work,
        List.of(PYTHON, "-I", "-c", "import os;print('GROUP',os.getpid(),os.getpgrp(),flush=True)"), "group.log")
            .build())) {
      assertThat(session.waitFor(TIMEOUT))
          .isTrue();
      assertThat(Files.readString(work.resolve("group.log")))
          .contains("GROUP " + session.pid() + " " + session.pid());
    }
    assertThat(ProcessHandle.current()
        .isAlive())
        .isTrue();
  }

  static final Map<String, String> CLOSE_SCRIPTS = Map.of(
      "descendant-ignores-term",
      "( trap '' TERM; exec /bin/sleep 60 ) & echo $! > d1.pid\necho > ready\nwhile :; do /bin/sleep 0.05; done\n",
      "handler-forks-and-stays",
      "trap '( trap \"\" TERM; exec /bin/sleep 60 ) & echo $! > late.pid' TERM\necho > ready\n"
          + "while :; do /bin/sleep 0.05; done\n",
      "handler-forks-and-exits",
      "trap '( trap \"\" TERM; exec /bin/sleep 60 ) & echo $! > late.pid; exit 0' TERM\necho > ready\n"
          + "while :; do /bin/sleep 0.05; done\n",
      "descendant-exits-during-grace",
      "( trap 'sleep 0.2; exit 0' TERM; while :; do /bin/sleep 0.01; done ) & echo $! > d1.pid\necho > ready\n"
          + "while :; do /bin/sleep 0.05; done\n",
      "several-first-gone",
      "/bin/sleep 0.01 & echo $! > d0.pid\n( trap '' TERM; exec /bin/sleep 60 ) & echo $! > d1.pid\n"
          + "( trap '' TERM; exec /bin/sleep 61 ) & echo $! > d2.pid\n/bin/sleep 0.3\necho > ready\n"
          + "while :; do /bin/sleep 0.05; done\n",
      "middle-exits-grandchild-ignores",
      "/bin/bash -c '( trap \"\" TERM; exec /bin/sleep 60 ) & echo $! > g1.pid; while :; do /bin/sleep 0.05; done' &"
          + " echo $! > m1.pid\n/bin/sleep 0.3\necho > ready\nwhile :; do /bin/sleep 0.05; done\n",
      "double-fork-before-close",
      "( ( trap '' TERM; exec /bin/sleep 60 ) & echo $! > orphan.pid ) \n/bin/sleep 0.2\necho > ready\n"
          + "while :; do /bin/sleep 0.05; done\n",
      "payload-exited-descendant-ignores",
      "( trap '' TERM; exec /bin/sleep 60 ) & echo $! > d1.pid\necho > ready\nexit 0\n",
      "handler-forks-many",
      "trap 'for i in 1 2 3 4 5 6 7 8; do ( trap \"\" TERM; exec /bin/sleep 60 ) & echo $! >> late.pid; done; exit 0'"
          + " TERM\necho > ready\nwhile :; do /bin/sleep 0.05; done\n");

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"descendant-ignores-term", "handler-forks-and-stays", "handler-forks-and-exits",
      "descendant-exits-during-grace", "several-first-gone", "middle-exits-grandchild-ignores",
      "double-fork-before-close", "payload-exited-descendant-ignores", "handler-forks-many"})
  void closeEndsEveryDescendantItCanSee(String variant) throws Exception {
    int repetitions = variant.startsWith("handler-forks") ? 10 : 3;
    List<String> results = new ArrayList<>();
    int survivedRuns = 0;
    for (int repetition = 0; repetition < repetitions; repetition++) {
      Path work = scratch(root, "close");
      SandboxedProcess session = closeSession(work, CLOSE_SCRIPTS.get(variant), Duration.ofSeconds(1));
      pids.add(session.pid());
      await(work.resolve("ready"));
      final Set<String> created = newInParent();
      long start = System.nanoTime();
      String failure = "none";
      try {
        session.close();
      } catch (RuntimeException closeFailure) {
        failure = closeFailure.toString();
      }
      long millis = (System.nanoTime() - start) / 1_000_000;
      Thread.sleep(100);
      List<Long> descendants = pidsIn(work);
      List<Long> survivors = alive(descendants);
      Set<String> left = newInParent();
      if (!survivors.isEmpty()) {
        survivedRuns++;
      }
      results.add("close-ms=" + millis + " pids=" + descendants + " survivors=" + survivors + " payloadAlive="
          + ProcessHandle.of(session.pid())
              .map(ProcessHandle::isAlive)
              .orElse(false) + " createdDuring=" + created + " leftInP=" + left + " failure=" + failure);
      for (long pid : survivors) {
        ProcessHandle.of(pid)
            .ifPresent(ProcessHandle::destroyForcibly);
      }
    }
    System.out.println("CLOSE " + variant + " survivedRuns=" + survivedRuns + "/" + repetitions + "\n  "
        + String.join("\n  ", results));
    assertThat(results)
        .allMatch(result -> result.contains("leftInP=[]") && result.contains("failure=none"));
    assertThat(survivedRuns)
        .isZero();
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"before-launch", "acl-hasEntries-1", "acl-removeInherited", "acl-hasEntries-2",
      "acl-hasEntries-3", "acl-hasEntries-4", "transform", "check-before", "check-during", "starter-after", "diagnostics-started"})
  void anInterruptAtEachStepRefusesKeepsTheFlagAndLeavesNothing(String stage) throws Exception {
    Path work = scratch(root, "int");
    List<String> diagnostics = new ArrayList<>();
    AtomicReference<String> port = new AtomicReference<>("unknown");
    Consumer<String> diagnosticSink = message -> {
      diagnostics.add(message);
      Matcher matcher = Pattern.compile("port=(\\d+)")
          .matcher(message);
      if (matcher.find()) {
        port.set(matcher.group(1));
      }
      if (stage.equals("diagnostics-started") && message.startsWith("sandboxed process started")) {
        try {
          Thread.sleep(300);
        } catch (InterruptedException _) {
          Thread.currentThread()
              .interrupt();
        }
        Thread.currentThread()
            .interrupt();
      }
    };
    UnaryOperator<String> transform = profile -> {
      Matcher matcher = Pattern.compile("localhost:(\\d+)")
          .matcher(profile);
      if (matcher.find()) {
        port.set(matcher.group(1));
      }
      if (stage.equals("transform")) {
        Thread.currentThread()
            .interrupt();
      }
      return profile;
    };
    SeatbeltProfileCheck check = (profile, directory, timeout) -> {
      if (stage.equals("check-before")) {
        Thread.currentThread()
            .interrupt();
      }
      if (stage.equals("check-during")) {
        SeatbeltProfileValidator.verify(profile, directory, timeout, (command, output) -> {
          Process helper = TestProcesses.startLogging(command, output);
          Thread.currentThread()
              .interrupt();
          return helper;
        });
        return;
      }
      SeatbeltProfileValidator.verify(profile, directory, timeout);
    };
    MacOsProcessStarter starter = (request, command, proxyPort, directory, enroll) -> {
      Process process = OsSandboxedProcessLauncher.startProcess(request, command, proxyPort, directory, enroll);
      pids.add(process.pid());
      if (stage.equals("starter-after")) {
        Thread.currentThread()
            .interrupt();
      }
      return process;
    };
    OsSandboxedProcessLauncher launcher = stage.equals("diagnostics-started")
        ? new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnosticSink)
        : MacOsLaunchers.of(diagnosticSink, temporary, transform, check, starter,
            new InterruptingDirectoryAcl(stage));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/bash", "-c", "cd '" + work + "' || exit 9\n"
            + "( trap '' TERM; exec /bin/sleep 60 ) & echo $! > child.pid\necho $$ > payload.pid\n/bin/sleep 60\n")
        .sandboxRoot(work)
        .workingDirectory(work.toFile())
        .logFile(work.resolve("payload.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(work), "work", AccessKind.READ, AccessKind.WRITE))
        .build();
    if (stage.equals("before-launch")) {
      Thread.currentThread()
          .interrupt();
    }
    String outcome;
    long start = System.nanoTime();
    try {
      SandboxedProcess session = launcher.launch(request);
      pids.add(session.pid());
      outcome = "launched pid=" + session.pid();
      Thread.interrupted();
      session.close();
    } catch (RuntimeException refusal) {
      StringBuilder chain = new StringBuilder(refusal.getClass()
          .getSimpleName() + ": " + refusal.getMessage());
      for (Throwable cause = refusal.getCause(); cause != null; cause = cause.getCause()) {
        chain.append(" <- ")
            .append(cause.getClass()
                .getSimpleName())
            .append(": ")
            .append(cause.getMessage());
      }
      for (Throwable suppressed : refusal.getSuppressed()) {
        chain.append(" [suppressed ")
            .append(suppressed)
            .append(']');
      }
      outcome = "refused " + chain;
    }
    boolean flag = Thread.interrupted();
    long millis = (System.nanoTime() - start) / 1_000_000;
    Thread.sleep(400);
    List<Long> started = pidsIn(work);
    List<Long> survivors = alive(started);
    Set<String> left = newInParent();
    String proxy = "unknown";
    if (!port.get()
        .equals("unknown")) {
      try (Socket socket = new Socket()) {
        socket.connect(new InetSocketAddress("127.0.0.1", Integer.parseInt(port.get())), 500);
        proxy = "OPEN";
      } catch (IOException closed) {
        proxy = "closed (" + closed.getMessage() + ")";
      }
    }
    System.out.println("INTERRUPT " + stage + " outcome=" + outcome + " flag=" + flag + " ms=" + millis
        + " started=" + started + " survivors=" + survivors + " leftInP=" + left + " proxy=" + proxy
        + " diagnostics=" + diagnostics);

    assertThat(outcome)
        .startsWith("refused");
    assertThat(flag)
        .isTrue();
    assertThat(left)
        .isEmpty();
    assertThat(proxy)
        .doesNotStartWith("OPEN");
    assertThat(survivors)
        .isEmpty();
  }

  @Test
  void theDiagnosticsFailureAfterThePayloadStartedLeavesNoDescendantAlive() throws Exception {
    Path work = scratch(root, "df");
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
      if (message.startsWith("sandboxed process started")) {
        try {
          Thread.sleep(300);
        } catch (InterruptedException _) {
          Thread.currentThread()
              .interrupt();
        }
        throw new IllegalStateException("diagnostics sink failed");
      }
    });
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/bash", "-c", "cd '" + work + "' || exit 9\n"
            + "( trap '' TERM; exec /bin/sleep 60 ) & echo $! > child.pid\necho $$ > payload.pid\n/bin/sleep 60\n")
        .sandboxRoot(work)
        .workingDirectory(work.toFile())
        .logFile(work.resolve("payload.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(work), "work", AccessKind.READ, AccessKind.WRITE))
        .build();
    String outcome;
    try {
      SandboxedProcess session = launcher.launch(request);
      pids.add(session.pid());
      outcome = "launched";
      session.close();
    } catch (RuntimeException refusal) {
      outcome = "refused " + refusal;
    }
    Thread.sleep(400);
    List<Long> started = pidsIn(work);
    List<Long> survivors = alive(started);
    System.out.println("DIAGNOSTICS-FAILURE outcome=" + outcome + " started=" + started + " survivors=" + survivors
        + " leftInP=" + newInParent());
    assertThat(survivors)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"interrupt-before-close", "interrupt-during-close"})
  void anInterruptedCloseStillEndsEverythingAndKeepsTheFlag(String variant) throws Exception {
    Path work = scratch(root, "ic");
    SandboxedProcess session = closeSession(work, CLOSE_SCRIPTS.get("descendant-ignores-term"),
        Duration.ofSeconds(1));
    pids.add(session.pid());
    await(work.resolve("ready"));
    Thread caller = Thread.currentThread();
    if (variant.equals("interrupt-before-close")) {
      caller.interrupt();
    } else {
      Thread.ofPlatform()
          .start(() -> {
            try {
              Thread.sleep(200);
            } catch (InterruptedException _) {
              return;
            }
            caller.interrupt();
          });
    }
    String failure = "none";
    long start = System.nanoTime();
    try {
      session.close();
    } catch (RuntimeException closeFailure) {
      failure = closeFailure.toString();
    }
    long millis = (System.nanoTime() - start) / 1_000_000;
    boolean flag = Thread.interrupted();
    Thread.sleep(100);
    List<Long> survivors = alive(pidsIn(work));
    Set<String> left = newInParent();
    System.out.println("INTERRUPTED-CLOSE " + variant + " failure=" + failure + " flag=" + flag + " ms=" + millis
        + " survivors=" + survivors + " leftInP=" + left);
    assertThat(failure)
        .isEqualTo("none");
    assertThat(flag)
        .isTrue();
    assertThat(survivors)
        .isEmpty();
    assertThat(left)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"normal-end", "early-exit", "killed-payload", "refused-profile", "killed-launcher-jvm"})
  void whatTheUserSeesInTheSharedParent(String variant) throws Exception {
    Path work = scratch(root, "uv");
    String report;
    switch (variant) {
      case "normal-end", "early-exit", "killed-payload" -> {
        String script = switch (variant) {
          case "normal-end" -> "exit 0";
          case "early-exit" -> "exit 3";
          default -> "/bin/sleep 60";
        };
        Set<String> during;
        try (SandboxedProcess session = closeSession(work, script, Duration.ofSeconds(1))) {
          pids.add(session.pid());
          during = newInParent();
          if (variant.equals("killed-payload")) {
            ProcessHandle.of(session.pid())
                .ifPresent(ProcessHandle::destroyForcibly);
          }
          session.waitFor(TIMEOUT);
        }
        report = "during=" + during + " after=" + newInParent();
        assertThat(newInParent())
            .isEmpty();
      }
      case "refused-profile" -> {
        OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, temporary,
            profile -> profile + "\n(invalid-operation-review4a)\n", SeatbeltProfileValidator::verify,
            (request, command, port, directory, enroll) ->
                OsSandboxedProcessLauncher.startProcess(request, command, port, directory, enroll),
            new MacOsDirectoryAcl());
        String outcome;
        try {
          launcher.launch(request(work, List.of("/usr/bin/true"), "true.log")
              .build())
              .close();
          outcome = "launched";
        } catch (RuntimeException refusal) {
          outcome = "refused " + refusal.getMessage();
        }
        report = "outcome=" + outcome + " after=" + newInParent();
        assertThat(newInParent())
            .isEmpty();
      }
      default -> {
        Path log = root.resolve("hold.log");
        final Process jvm = otherJvm(List.of("hold", work.toString(), probe.toString(), "none"), scratch(root, "hj"),
            scratch(root, "he"), log);
        long deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!Files.readString(log)
            .contains("PAYLOAD ") && System.nanoTime() < deadline) {
          Thread.sleep(20);
        }
        Matcher matcher = Pattern.compile("PAYLOAD (\\d+)")
            .matcher(Files.readString(log));
        assertThat(matcher.find())
            .isTrue();
        long payload = Long.parseLong(matcher.group(1));
        pids.add(payload);
        final Set<String> during = newInParent();
        jvm.destroyForcibly();
        assertThat(jvm.waitFor(10, TimeUnit.SECONDS))
            .isTrue();
        Thread.sleep(300);
        Set<String> afterKill = newInParent();
        final boolean payloadAlive = ProcessHandle.of(payload)
            .map(ProcessHandle::isAlive)
            .orElse(false);
        final String listing = TestProcesses.run(List.of("/bin/ls", "-leA", sharedParent.toString()))
            .output();
        ProcessHandle.of(payload)
            .ifPresent(ProcessHandle::destroyForcibly);
        Thread.sleep(300);
        List<Long> keepers = new ArrayList<>();
        for (String name : afterKill) {
          leftovers.add(sharedParent.resolve(name));
          keepers.add(TestPortKeepers.recordedIn(sharedParent.resolve(name)));
        }
        final List<Long> listedBeforeTheReap = TestPortKeepers.listed();
        final Set<String> afterTheReap;
        final List<Long> notReaped = new ArrayList<>();
        try {
          try (SandboxedProcess reaping = closeSession(scratch(root, "ur"), "exit 0", Duration.ofSeconds(1))) {
            assertThat(reaping.waitFor(TIMEOUT))
                .isTrue();
          }
          afterTheReap = newInParent();
          for (long keeper : keepers) {
            if (!TestPortKeepers.gone(keeper)) {
              notReaped.add(keeper);
            }
          }
        } finally {
          for (long keeper : keepers) {
            TestPortKeepers.endIfStillListed(keeper);
          }
        }
        report = "during=" + during + " afterJvmKill=" + afterKill + " payloadAlive=" + payloadAlive + " listing="
            + listing.replace('\n', '|');
        System.out.println("USER-VIEW-REAP keepers=" + keepers + " listedBeforeTheReap=" + listedBeforeTheReap
            + " afterTheReap=" + afterTheReap + " notReaped=" + notReaped);
        assertThat(afterKill)
            .isNotEmpty();
        assertThat(keepers)
            .hasSameSizeAs(afterKill)
            .allMatch(keeper -> keeper > 1);
        assertThat(listedBeforeTheReap)
            .containsAll(keepers);
        assertThat(afterTheReap)
            .isEmpty();
        assertThat(notReaped)
            .isEmpty();
      }
    }
    System.out.println("USER-VIEW " + variant + " " + report);
  }

  @Test
  void everySessionDirectoryLeavesTheSameSocketNameRoom() throws Exception {
    Path parent = scratch(root, "names");
    java.util.TreeMap<Integer, Integer> lengths = new java.util.TreeMap<>();
    for (int index = 0; index < 400; index++) {
      try (ClosingDirectory directory = new ClosingDirectory(SessionSocketTestSupport.directory(parent))) {
        lengths.merge(directory.path()
            .getFileName()
            .toString()
            .length(), 1, Integer::sum);
      }
    }
    System.out.println("NAME-LENGTHS " + lengths);
    assertThat(lengths)
        .containsOnlyKeys(16);
  }

  @Test
  void theSocketNameRoomUnderTheSharedParent() throws Exception {
    Path work = scratch(root, "room");
    List<List<String>> rows = new ArrayList<>();
    for (int length = 8; length <= 24; length++) {
      rows.add(row("len-" + length, "bind-name", length));
    }
    String rowsPath = rowsFile(rows, "room");
    Files.copy(Path.of(rowsPath), work.resolve("room-rows.json"));
    String output;
    try (SandboxedProcess session = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request(work,
        List.of(PYTHON, "-I", probe.toString(), "rows", work.resolve("room-rows.json")
            .toString(), "x"), "room.log")
                .build())) {
      assertThat(session.waitFor(TIMEOUT))
          .isTrue();
      output = Files.readString(work.resolve("room.log"));
    }
    Matcher matcher = Pattern.compile("DIRECTORY (\\S+)")
        .matcher(output);
    assertThat(matcher.find())
        .isTrue();
    String directory = matcher.group(1);
    System.out.println("ROOM D=" + directory + " bytes=" + directory.getBytes(StandardCharsets.UTF_8)
        .length + " "
        + outcomes(output));
    assertThat(outcomes(output)
        .get("len-13"))
        .isEqualTo("OK");
    assertThat(outcomes(output)
        .get("len-14"))
        .contains("path too long");
  }

}
