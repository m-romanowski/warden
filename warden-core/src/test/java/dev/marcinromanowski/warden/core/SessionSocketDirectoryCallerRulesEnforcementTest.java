package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.UnaryOperator;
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
class SessionSocketDirectoryCallerRulesEnforcementTest {

  private static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final Duration TIMEOUT = Duration.ofSeconds(25);
  private static final String PROBE =
      """
      import os,socket,errno
      def err(e): return errno.errorcode.get(e.errno, str(e.errno))
      d=os.environ['WARDEN_SOCKET_DIR']
      os.chdir(d)
      try:
       s=socket.socket(socket.AF_UNIX); s.bind('s'); s.listen(1)
       c=socket.socket(socket.AF_UNIX); c.connect('s'); print('BIND OK')
      except OSError as e: print('BIND ERR', err(e))
      try:
       created=open(os.path.join(d,'regular'),'w'); created.close(); print('REGULAR CREATED')
      except OSError as e: print('REGULAR ERR', err(e))
      parent=os.path.dirname(os.path.dirname(d))
      sibling=parent+'-sibling'
      try:
       os.mkdir(sibling); os.rename(sibling, sibling+'-moved'); os.rmdir(sibling+'-moved'); print('SIBLING OK')
      except OSError as e: print('SIBLING ERR', err(e))
      try:
       f=os.path.join(parent,'beside'); created=open(f,'w'); created.close(); os.rename(f,f+'-moved'); os.unlink(f+'-moved'); print('BESIDE OK')
      except OSError as e: print('BESIDE ERR', err(e))
      try:
       os.rename(parent, parent+'-moved'); print('PARENT MOVED'); os.rename(parent+'-moved', parent)
      except OSError as e: print('PARENT ERR', err(e))
      """;

  private Path root;

  @BeforeEach
  void prepare() throws IOException {
    root = Files.createTempDirectory(Path.of("/private/tmp"), "wr")
        .toRealPath();
    Files.createDirectories(root.resolve("one/two"));
  }

  @AfterEach
  void removeOnlyThisTestsFiles() throws IOException {
    try (Stream<Path> paths = Files.walk(root)) {
      for (Path path : paths.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(path);
      }
    }
  }

  @Test
  void temporaryDirectoryNamedThroughTheDataVolumeStillGrantsTheSocketsAndHoldsTheLocks() throws Exception {
    Path dataVolumeSpelling = Path.of("/System/Volumes/Data" + root.resolve("one/two"));

    String output = launch(MacOsLaunchers.of(_ -> {}, dataVolumeSpelling, UnaryOperator.identity()),
        request(List.of()));

    assertThat(output)
        .contains("BIND OK", "REGULAR ERR EPERM", "SIBLING OK", "PARENT ERR EPERM");
  }

  @ParameterizedTest
  @ValueSource(strings = {"/usr/bin", "/usr/bin/true"})
  void callerExecuteDenyOverTheCheckHelperDoesNotRefuseThePayloadOutsideIt(String denied) throws Exception {
    String output = launch(launcher(), request(List.of(
        FilesystemRule.deny(denied.equals("/usr/bin") ? RulePath.tree(denied) : RulePath.literal(denied),
            "no system tools", AccessKind.EXECUTE))));

    assertThat(output)
        .contains("BIND OK");
  }

  @Test
  void filesAndDirectoriesBesideTheDirectoryAndItsParentKeepTheirOrdinaryGrants() throws Exception {
    String output = launch(launcher(), request(List.of()));

    assertThat(output)
        .contains("BIND OK", "SIBLING OK", "BESIDE OK", "PARENT ERR EPERM");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "os.chmod(d,0o500)",
      "os.chflags(d,stat.UF_IMMUTABLE)",
      "os.chflags(os.path.join(d,'s'),stat.UF_IMMUTABLE)"})
  void thePayloadCannotKeepItsSessionDirectoryFromBeingRemoved(String change) throws Exception {
    String code = "import os,socket,stat\nd=os.environ['WARDEN_SOCKET_DIR']\nos.chdir(d)\n"
        + "s=socket.socket(socket.AF_UNIX)\ns.bind('s')\ntry:\n " + change + "\nexcept OSError:\n pass\n";
    SandboxLaunchRequest request = request(List.of(PYTHON, "-I", "-c", code), List.of());

    launch(launcher(), request);

    try (Stream<Path> children = Files.list(root.resolve("one/two")
        .resolve(LauncherSessionDirectory.NAME))) {
      assertThat(children.toList())
          .isEmpty();
    }
  }

  @Test
  void thePayloadCannotOpenItsSessionDirectoryToOtherUsers() throws Exception {
    String code = "import os,stat\nd=os.environ['WARDEN_SOCKET_DIR']\ntry:\n os.chmod(d,0o777)\nexcept OSError:\n pass\n"
        + "print('MODE %o' % stat.S_IMODE(os.stat(d).st_mode))";
    SandboxLaunchRequest request = request(List.of(PYTHON, "-I", "-c", code), List.of());

    assertThat(launch(launcher(), request))
        .contains("MODE 700");
  }

  @ParameterizedTest
  @ValueSource(strings = {"os.chmod(d,0o500)", "os.chmod(d,0o777)", "os.chmod(d+'/s',0o777)",
      "os.chflags(d,stat.UF_IMMUTABLE)", "os.chflags(d+'/s',stat.UF_IMMUTABLE)",
      "os.chown(d,os.getuid(),os.getgid())", "os.chown(d+'/s',os.getuid(),os.getgid())",
      "os.chmod(os.path.dirname(d),0o500)", "os.chflags(os.path.dirname(d),stat.UF_IMMUTABLE)",
      "os.chown(os.path.dirname(d),os.getuid(),os.getgid())"})
  void sessionAttributesCannotBeChangedByThePayload(String change) throws Exception {
    String code = "import os,socket,stat,errno,sys\n"
        + "d=sys.argv[1] if len(sys.argv)>1 else os.environ['WARDEN_SOCKET_DIR']\n"
        + "s=socket.socket(socket.AF_UNIX)\ns.bind(d+'/s')\ntry:\n " + change
        + "\n print('CHANGE OK')\nexcept OSError as e:\n print('CHANGE ERR',errno.errorcode[e.errno])\n"
        + "finally:\n if len(sys.argv)>1:\n  os.chflags(os.path.dirname(d),0)\n"
        + "  os.chmod(os.path.dirname(d),0o700)\n  os.chflags(d,0)\n  os.chmod(d,0o700)\n  os.chflags(d+'/s',0)\n";
    Path control = Files.createDirectory(root.resolve("control"));
    SandboxExecResult outside = TestProcesses.run(List.of(PYTHON, "-I", "-c", code, control.toString()));
    try {
      String output = launch(launcher(), request(List.of(PYTHON, "-I", "-c", code), List.of()));

      assertThat(outside.output())
          .contains("CHANGE OK");
      assertThat(outside.exitCode())
          .isZero();
      assertThat(output)
          .contains("CHANGE ERR EPERM");
    } finally {
      String repair = "import os,sys\nfor base,dirs,files in os.walk(sys.argv[1]):\n"
          + " os.chflags(base,0)\n os.chmod(base,0o700)\n for name in files:\n  os.chflags(os.path.join(base,name),0)";
      TestProcesses.run(List.of(PYTHON, "-I", "-c", repair, root.toString()));
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void callerWriteAndReadWriteDeniesCoverTheSessionDirectory(boolean denyRead) throws Exception {
    String code = "import os,socket,errno\nd=os.environ['WARDEN_SOCKET_DIR']\ns=socket.socket(socket.AF_UNIX)\n"
        + "try:\n s.bind(d+'/s')\n print('BIND OK')\nexcept OSError as e:\n print('BIND ERR',errno.errorcode[e.errno])";
    String control = launch(launcher(), request(List.of(PYTHON, "-I", "-c", code), List.of()));
    AccessKind[] kinds = denyRead ? new AccessKind[] {AccessKind.READ, AccessKind.WRITE} : new AccessKind[] {AccessKind.WRITE};
    String output = launch(launcher(), request(List.of(PYTHON, "-I", "-c", code), List.of(
        FilesystemRule.deny(RulePath.tree(root.resolve("one")), "caller deny", kinds))));

    assertThat(control)
        .contains("BIND OK");
    assertThat(output)
        .contains("BIND ERR EPERM");
  }

  @Test
  void theCallerReadDenyOverTheDirectoryRefusesItsMetadataButNotItsSockets() throws Exception {
    String code =
        """
        import os, socket, errno
        d = os.environ['WARDEN_SOCKET_DIR']
        try:
            os.stat(d)
            print('STAT OK')
        except OSError as error:
            print('STAT ERR', errno.errorcode[error.errno])
        os.chdir(d)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.settimeout(2)
        server.bind('stream')
        server.listen(1)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(2)
        client.connect('stream')
        client.sendall(b'stream')
        accepted, _ = server.accept()
        assert accepted.recv(16) == b'stream'
        print('STREAM OK')
        for name in ('sendto', 'sendmsg'):
            receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            receiver.settimeout(2)
            receiver.bind(name)
            sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            if name == 'sendto':
                sender.sendto(b'datagram', name)
            else:
                sender.sendmsg([b'datagram'], [], 0, name)
            assert receiver.recv(16) == b'datagram'
            print(name.upper(), 'OK')
        """;
    List<String> command = List.of(PYTHON, "-I", "-c", code);
    String control = launch(launcher(), request(command, List.of()));
    String denied = launch(launcher(), request(command, List.of(
        FilesystemRule.deny(RulePath.tree(root.resolve("one")), "caller read deny", AccessKind.READ))));

    assertThat(control)
        .contains("STAT OK", "STREAM OK", "SENDTO OK", "SENDMSG OK");
    assertThat(denied)
        .contains("STAT ERR EPERM", "STREAM OK", "SENDTO OK", "SENDMSG OK");
  }

  private OsSandboxedProcessLauncher launcher() {
    return MacOsLaunchers.of(_ -> {}, root.resolve("one/two"), UnaryOperator.identity());
  }

  private String launch(OsSandboxedProcessLauncher launcher, SandboxLaunchRequest request) throws Exception {
    try (SandboxedProcess process = launcher.launch(request)) {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    return Files.readString(root.resolve("child.log"));
  }

  private SandboxLaunchRequest request(List<FilesystemRule> extra) {
    return request(List.of(PYTHON, "-I", "-c", PROBE), extra);
  }

  private SandboxLaunchRequest request(List<String> command, List<FilesystemRule> extra) {
    final SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command.toArray(String[]::new))
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolve("child.log")
            .toFile());
    List<FilesystemRule> rules = new ArrayList<>(ServicePayloads.installGrants("/opt/homebrew"));
    rules.add(FilesystemRule.allow(RulePath.tree(root), "workspace", AccessKind.READ, AccessKind.WRITE));
    for (Path step = root; step != null; step = step.getParent()) {
      rules.add(FilesystemRule.allow(RulePath.literal(step), "traversal", AccessKind.READ));
    }
    rules.add(FilesystemRule.allow(RulePath.literal("/opt"), "tool traversal", AccessKind.READ));
    rules.add(FilesystemRule.allow(RulePath.literal("/opt/homebrew"), "tool traversal", AccessKind.READ));
    rules.addAll(extra);
    rules.forEach(builder::filesystemRule);
    return builder.build();
  }
}
