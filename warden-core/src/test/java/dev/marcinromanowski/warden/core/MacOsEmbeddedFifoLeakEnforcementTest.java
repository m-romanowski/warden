package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.EmbeddedTerminalStarter;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.LockSupport;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsEmbeddedFifoLeakEnforcementTest {

  static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final String SLEEP = "exec /bin/sleep 600";
  private static final String MEMBER = "/usr/bin/perl -MPOSIX -e 'my $p=fork; defined $p or die \"fork $!\"; if (!$p) {"
      + " POSIX::setsid(); exec \"/bin/sleep\", \"600\"; POSIX::_exit(127); } open(my $f, \">\", \"member.pid.next\") or die"
      + " \"open $!\"; print $f $p; close $f; rename(\"member.pid.next\", \"member.pid\") or die \"rename $!\";'; " + SLEEP;
  static final String RUNNER =
      """
      import os,pty,sys,traceback
      root,name,directory=sys.argv[1:4];command=sys.argv[4:]
      def publish(suffix,text):
          path=os.path.join(root,name+suffix)
          with open(path+'.next','w') as written:written.write(text)
          os.replace(path+'.next',path)
      try:
          pid,master=pty.fork()
          if not pid:
              try:
                  if directory:os.chdir(directory)
                  os.execv(command[0],command)
              finally:
                  publish('.child-error',traceback.format_exc());os._exit(127)
          publish('.leader',str(pid))
          while True:
              try:
                  if not os.read(master,65536):break
              except OSError:break
      except BaseException:
          publish('.error',traceback.format_exc())
      """;
  private static final short SET_SIGNAL_DEFAULTS = 0x0004;
  private static final short SET_SIGNAL_MASK = 0x0008;
  private static final short CLOEXEC_DEFAULT = 0x4000;
  private static final List<String> NAMES = List.of("a-root", "a-monitor", "a-runner", "b-root", "b-monitor", "b-runner",
      "b-member");
  private static final List<String> SESSION_B = List.of("b-runner", "b-root", "b-monitor", "b-member");
  private static final List<String> KILLED_IN_CLEANUP = List.of("b-member", "b-runner", "a-runner", "b-root", "a-root");
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(90);
  private static final Duration END_LIMIT = Duration.ofSeconds(20);
  private static final Duration AFTER_THE_KILL = Duration.ofSeconds(2);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

  @TempDir
  private Path temporary;

  private final NativePortKeeperKernel kernel = NativePortKeeperKernel.open();

  @Test
  void embeddedStarterThatLeaksDescriptorsKeepsNoOtherSessionsCommandFifo() throws Exception {
    FifoLeakLeg closingStarter = firstMonitorAfterTheKill("cloexec-default", true);
    FifoLeakLeg leakingStarter = firstMonitorAfterTheKill("leaking", false);

    assertThat(List.of(closingStarter, leakingStarter))
        .allSatisfy(leg -> {
          assertThat(leg.firstMonitorFifos())
              .isNotEmpty();
          assertThat(leg.sharedWithSessionB())
              .containsOnlyKeys(SESSION_B)
              .allSatisfy((role, shared) -> assertThat(shared)
                  .isEmpty());
          assertThat(leg.firstMonitorAfterTheKill())
              .isEmpty();
        });
  }

  private FifoLeakLeg firstMonitorAfterTheKill(String name, boolean closeOnExecDefault) throws Exception {
    Path root = Files.createDirectory(temporary.toRealPath()
        .resolve(name));
    Path protocol = root.resolve("protocol");
    Process child = TestProcesses.start(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionsMain.class.getName(), root.toString(), protocol.toString(), Boolean.toString(closeOnExecDefault)));
    if (child.pid() <= 1) {
      throw new IllegalStateException("the sessions JVM started with pid " + child.pid());
    }
    TestProcessOutput printed = TestProcessOutput.of(child);
    Map<String, MacOsPortKeeperToken> tokens = new LinkedHashMap<>();
    try {
      List<String> ready = protocolLine(child, protocol);
      System.out.println("R11 " + name + " sessions JVM " + child.pid() + " said " + ready);
      assertThat(ready)
          .hasSize(NAMES.size() + 1)
          .first()
          .isEqualTo("ready");
      for (int index = 0; index < NAMES.size(); index++) {
        int pid = Integer.parseInt(ready.get(index + 1));
        assertThat(pid)
            .isGreaterThan(1);
        String role = NAMES.get(index);
        kernel.read(pid)
            .ifPresent(read -> tokens.put(role, read.token()));
      }
      assertThat(tokens.keySet())
          .containsExactlyElementsOf(NAMES);
      Set<String> firstFifos = fifos(tokens.get("a-monitor"));
      System.out.println("R11 " + name + " a-monitor FIFOs " + firstFifos);
      Map<String, Set<String>> sharedWithSessionB = new LinkedHashMap<>();
      for (String role : SESSION_B) {
        Set<String> held = fifos(tokens.get(role));
        Set<String> shared = new LinkedHashSet<>(held);
        shared.retainAll(firstFifos);
        sharedWithSessionB.put(role, shared);
        System.out.println("R11 " + name + " " + role + " FIFOs " + held + ", on session A's FIFOs " + shared);
      }

      child.destroyForcibly();
      assertThat(child.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      pause(AFTER_THE_KILL);

      Optional<PortKeeperRead> firstMonitor = sameProcess(tokens.get("a-monitor"));
      System.out.println("R11 " + name + " " + AFTER_THE_KILL + " after the kill: a-monitor " + firstMonitor + ", b-monitor "
          + sameProcess(tokens.get("b-monitor")) + ", a-root " + sameProcess(tokens.get("a-root")) + ", b-member "
          + sameProcess(tokens.get("b-member")));
      return new FifoLeakLeg(firstFifos, sharedWithSessionB, firstMonitor);
    } finally {
      child.destroyForcibly();
      child.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
      cleanUp(name, root, tokens);
      System.out.println("R11 " + name + " sessions JVM printed " + printed(printed));
      try (Stream<Path> files = Files.list(root)) {
        for (Path failed : files.filter(file -> file.getFileName()
                .toString()
                .endsWith("error"))
            .toList()) {
          System.out.println("R11 " + name + " " + failed.getFileName() + ": " + Files.readString(failed));
        }
      }
    }
  }

  private void cleanUp(String name, Path root, Map<String, MacOsPortKeeperToken> tokens) {
    for (String role : KILLED_IN_CLEANUP) {
      MacOsPortKeeperToken token = tokens.get(role);
      boolean alive = token != null && token.pid() > 1 && sameProcess(token)
          .isPresent();
      if (alive) {
        System.out.println("R11 " + name + " cleanup KILL " + role + " " + token.pid() + " answered "
            + kernel.signal(token, MacOsPortKeeper.KILL));
      }
    }
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (anyAlive(tokens) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
    Path sessions = root.resolve(LauncherSessionDirectory.NAME);
    if (Files.isDirectory(sessions)) {
      MacOsSessionStore.sweep(sessions, MacOsLaunchServices.defaults()
          .rootedAt(root), SandboxTimeouts.defaults(), line -> System.out.println("R11 " + name + " sweep: " + line));
    }
    for (Map.Entry<String, MacOsPortKeeperToken> entry : tokens.entrySet()) {
      Optional<PortKeeperRead> left = sameProcess(entry.getValue());
      if (left.isPresent()) {
        System.out.println("R11 " + name + " left after the cleanup: " + entry.getKey() + " " + left.get());
      }
    }
  }

  private boolean anyAlive(Map<String, MacOsPortKeeperToken> tokens) {
    for (MacOsPortKeeperToken token : tokens.values()) {
      if (sameProcess(token)
          .isPresent()) {
        return true;
      }
    }
    return false;
  }

  private Optional<PortKeeperRead> sameProcess(MacOsPortKeeperToken token) {
    if (token == null) {
      return Optional.empty();
    }
    return kernel.read(token.pid())
        .filter(read -> read.token()
            .uniqueId() == token.uniqueId() && !read.zombie());
  }

  private static Set<String> fifos(MacOsPortKeeperToken token) throws IOException {
    Set<String> found = new LinkedHashSet<>();
    if (token == null) {
      return found;
    }
    SandboxExecResult listed = TestProcesses.run(List.of("/usr/sbin/lsof", "-a", "-p", Integer.toString(token.pid()), "-F",
        "ftdi"));
    String descriptor = "";
    String type = "";
    String device = "";
    for (String line : listed.output()
        .lines()
        .toList()) {
      if (line.startsWith("f")) {
        descriptor = line.substring(1);
        type = "";
        device = "";
      } else if (line.startsWith("t")) {
        type = line.substring(1);
      } else if (line.startsWith("d")) {
        device = line.substring(1);
      } else if (line.startsWith("i") && type.equals("FIFO")) {
        found.add("device " + device + " inode " + line.substring(1) + " (fd " + descriptor + ")");
      }
    }
    Set<String> identities = new LinkedHashSet<>();
    for (String entry : found) {
      identities.add(entry.substring(0, entry.indexOf(" (fd ")));
    }
    System.out.println("R11 lsof of pid " + token.pid() + " exit " + listed.exitCode() + ": FIFO descriptors " + found);
    return identities;
  }

  private static List<String> protocolLine(Process child, Path protocol) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (deadline.ahead()) {
      if (Files.exists(protocol)) {
        String written = Files.readString(protocol);
        if (written.endsWith("\n")) {
          return List.of(written.strip()
              .split(" "));
        }
      }
      if (!child.isAlive()) {
        break;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return List.of("no protocol line, sessions JVM alive " + child.isAlive());
  }

  private static String printed(TestProcessOutput output) throws InterruptedException {
    try {
      return output.whole()
          .get(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    } catch (ExecutionException | TimeoutException unread) {
      return output.readSoFar() + " (unread: " + unread + ")";
    }
  }

  private static void pause(Duration wait) {
    MonotonicDeadline deadline = MonotonicDeadline.after(wait);
    while (deadline.ahead()) {
      LockSupport.parkNanos(deadline.remaining()
          .toNanos());
    }
  }

  static final class SessionsMain {

    private SessionsMain() {}

    public static void main(String[] args) throws Exception {
      Path root = Path.of(args[0]);
      Path protocol = Path.of(args[1]);
      boolean closeOnExecDefault = Boolean.parseBoolean(args[2]);
      NativePortKeeperKernel kernel = NativePortKeeperKernel.open();
      List<Integer> runners = new CopyOnWriteArrayList<>();
      EmbeddedTerminalStarter starter = launch -> started(kernel, launch, closeOnExecDefault, root, runners);
      OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(),
          System.out::println, SeatbeltServiceGrants.DECIDED, new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS,
          ProxyLaunchSettings.ofThisMachine(), MacOsLaunchServices.defaults()
              .rootedAt(root));
      SandboxedProcess first = launcher.launch(request(root, "a", SLEEP, starter));
      SandboxedProcess second = launcher.launch(request(root, "b", MEMBER, starter));
      int member = awaitPid(root.resolve("b")
          .resolve("member.pid"));
      int firstRoot = Math.toIntExact(first.pid());
      int secondRoot = Math.toIntExact(second.pid());
      Files.writeString(protocol, "ready " + firstRoot + " " + monitorOf(kernel, firstRoot) + " " + runners.get(0) + " "
          + secondRoot + " " + monitorOf(kernel, secondRoot) + " " + runners.get(1) + " " + member + "\n",
          StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
      while (true) {
        LockSupport.park();
      }
    }

    private static SandboxLaunchRequest request(Path root, String name, String script, EmbeddedTerminalStarter starter)
        throws IOException {
      Path workspace = Files.createDirectories(root.resolve(name));
      return SandboxLaunchRequest.command("/bin/sh", "-c", script)
          .sandboxRoot(workspace)
          .workingDirectory(workspace.toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "embedded FIFO rows", AccessKind.READ, AccessKind.WRITE,
              AccessKind.EXECUTE))
          .embeddedTerminal(starter)
          .build();
    }

    private static Process started(NativePortKeeperKernel kernel, EmbeddedTerminalLaunch launch, boolean closeOnExecDefault,
        Path root, List<Integer> runners) throws IOException {
      String name = "runner-" + runners.size();
      List<String> arguments = new ArrayList<>(List.of(PYTHON, "-I", "-c", RUNNER, root.toString(), name,
          launch.workingDirectory() == null ? "" : launch.workingDirectory()
              .toString()));
      arguments.addAll(launch.command());
      List<String> environment = launch.environment()
          .entrySet()
          .stream()
          .map(entry -> entry.getKey() + "=" + entry.getValue())
          .toList();
      short flags = (short) (SET_SIGNAL_DEFAULTS | SET_SIGNAL_MASK | (closeOnExecDefault ? CLOEXEC_DEFAULT : 0));
      List<PortKeeperFileAction> nulled = List.of(PortKeeperFileAction.open(0, MacOsPortKeeper.DEV_NULL, MacOsPortKeeper.READ_ONLY),
          PortKeeperFileAction.open(1, MacOsPortKeeper.DEV_NULL, MacOsPortKeeper.WRITE_ONLY),
          PortKeeperFileAction.open(2, MacOsPortKeeper.DEV_NULL, MacOsPortKeeper.WRITE_ONLY));
      PortKeeperSpawnAnswer answer = kernel.spawn(new PortKeeperSpawn(PYTHON, arguments, environment, flags,
          MacOsPortKeeper.EMPTY_SIGNAL_MASK, MacOsPortKeeper.SIGNAL_DEFAULTS, nulled));
      if (answer.error() != 0) {
        throw new IOException("posix_spawn of the PTY runner failed with errno " + answer.error());
      }
      if (answer.pid() <= 1) {
        throw new IOException("posix_spawn of the PTY runner answered pid " + answer.pid());
      }
      runners.add(answer.pid());
      int leader = awaitPid(root.resolve(name + ".leader"));
      Process driver = TestProcesses.start(List.of("/bin/sh", "-c", "while /bin/kill -0 \"$0\" 2> /dev/null; do /bin/sleep 0.2;"
          + " done", Integer.toString(answer.pid())));
      return new EmbeddedTerminalProcess(driver, leader);
    }

    private static int monitorOf(NativePortKeeperKernel kernel, int payloadRoot) {
      MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
      List<Integer> monitors = List.of();
      while (deadline.ahead()) {
        monitors = kernel.ownUserProcesses()
            .stream()
            .filter(pid -> unsandboxedChild(kernel, pid, payloadRoot))
            .toList();
        if (monitors.size() == 1) {
          return monitors.getFirst();
        }
        LockSupport.parkNanos(POLL_NANOS);
      }
      throw new IllegalStateException("payload root " + payloadRoot + " has unsandboxed children " + monitors);
    }

    private static boolean unsandboxedChild(NativePortKeeperKernel kernel, int pid, int parent) {
      try {
        return kernel.read(pid)
            .filter(read -> read.token()
                .ppid() == parent && !read.zombie())
            .isPresent() && kernel.sandboxed(pid) == 0;
      } catch (RuntimeException unread) {
        return false;
      }
    }

    private static int awaitPid(Path file) throws IOException {
      MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
      while (!Files.exists(file) && deadline.ahead()) {
        LockSupport.parkNanos(POLL_NANOS);
      }
      int pid = Integer.parseInt(Files.readString(file)
          .strip());
      if (pid <= 1) {
        throw new IllegalStateException(file + " names pid " + pid);
      }
      return pid;
    }
  }
}
