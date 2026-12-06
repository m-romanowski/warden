package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketRuntimeEnforcementTest {
  @TempDir
  Path temporary;

  @Test
  void failureToExecTheWrappedCommandRefusesTheLaunchWithItsReason() {
    var request = SandboxLaunchRequest.command("/nonexistent/warden-payload")
        .sandboxRoot(temporary)
        .logFile(temporary.resolve("failed.log")
        .toFile())
        .build();
    assertThatThrownBy(() -> OsSandboxedProcessLauncher.startProcess(request, request.command(), "http://127.0.0.1:12345", null, _ -> {}))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("exec")
        .hasMessageContaining("No such file");
  }

  @Test
  void anUnavailableLocaleAndCallerPerlOptionsNeverWriteToThePayloadLog() throws Exception {
    var request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(temporary)
        .environment(Map.of("LC_ALL", "WARDEN_UNAVAILABLE.UTF-8", "PERL5OPT", "-MWardenMissingModule"))
        .logFile(temporary.resolve("locale.log")
        .toFile())
        .build();
    Process process = OsSandboxedProcessLauncher.startProcess(request, request.command(), "http://127.0.0.1:12345", null, _ -> {});
    try {
      assertThat(process.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
      assertThat(Files.readString(request.logFile()
          .toPath()))
          .isEmpty();
    } finally {
      SessionProcessTermination.stop(process, java.time.Duration.ofMillis(50));
    }
  }

  @Test
  void eightHundredThousandPerlBytesHaveTheSameRoomAsUnprefixedBytes() throws Exception {
    for (String name : List.of("WARDEN_LARGE", "PERL_LARGE", "PERL_BADLANG", "PERL_UNICODE", "PERL_HASH_SEED", "PERL_SIGNALS")) {
      var request = SandboxLaunchRequest.command("/usr/bin/true")
          .sandboxRoot(temporary)
          .environment(Map.of(name, "x".repeat(800_000)))
          .logFile(temporary.resolve(name + ".log")
          .toFile())
          .build();
      Process process = OsSandboxedProcessLauncher.startProcess(request, request.command(), "http://127.0.0.1:12345", null, _ -> {});
      try {
        assertThat(process.waitFor(5, TimeUnit.SECONDS))
            .isTrue();
        assertThat(process.exitValue())
            .isZero();
      } finally {
        SessionProcessTermination.stop(process, java.time.Duration.ofMillis(50));
      }
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"PERL_UNICODE", "PERL_HASH_SEED", "PERL_PERTURB_KEYS", "PERL_SIGNALS"})
  void invalidCallerPerlStartupValuesReachThePayloadWithoutAffectingTheMonitor(String name) throws Exception {
    var request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(temporary)
        .environment(Map.of(name, "invalid-value"))
        .logFile(temporary.resolve("invalid.log")
        .toFile())
        .build();
    Process process = OsSandboxedProcessLauncher.startProcess(request, request.command(), "http://127.0.0.1:12345", null, _ -> {});
    try {
      assertThat(process.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
    } finally {
      SessionProcessTermination.stop(process, java.time.Duration.ofMillis(50));
    }
    assertThat(Files.readString(request.logFile()
        .toPath()))
        .isEmpty();
  }

  @Test
  void everyInheritedEnvironmentByteAndItsPositionMatchesTheDirectStart() throws Exception {
    String relay =
        """
        import os,sys
        os.environb[b'PERL_RAW']=b'raw\\xff\\xfe\\n$()'
        os.environb[b'PERL5LIB']=b'/missing\\xff'
        for key in (b'PERL_UNICODE',b'PERL_HASH_SEED',b'PERL_PERTURB_KEYS',b'PERL_BADLANG',b'PERL_SIGNALS'):
            os.environb[key]=b'\\xff\\xfe space\\n"${HOME}\\t'+key
        os.execv(sys.argv[1],sys.argv[1:])
        """;
    SandboxExecResult result = TestProcesses.run(List.of("/opt/homebrew/bin/python3", "-I", "-c", relay,
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SessionSocketEnvironmentMain.class.getName(), temporary.toString()));
    assertThat(result.exitCode())
        .isZero();
    assertThat(Files.readString(temporary.resolve("wrapped.json")))
        .isEqualTo(Files.readString(temporary.resolve("direct.json")));
    assertThat(Files.readString(temporary.resolve("environment.log")))
        .isEmpty();
  }

  @Test
  void anInterpreterThatExitsBeforeTheHandshakeRefusesWithItsExitReason() {
    Path output = temporary.resolve("interpreter.log");
    ProcessBuilder builder = TestProcesses.builder(List.of("/usr/bin/true"))
        .redirectErrorStream(true)
        .redirectOutput(output.toFile());
    assertThatThrownBy(() -> MacOsSessionControl.start(builder, null, java.time.Duration.ofSeconds(2), prepared -> {
      java.util.List<String> command = new java.util.ArrayList<>(prepared.command());
      command.set(2, command.get(2)
          .replace("/usr/bin/perl", "/usr/bin/false"));
      prepared.command(command);
      return TestProcesses.startBuilder(prepared);
    }))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("before exec")
        .hasMessageContaining("exit 1");
  }

  @Test
  void theDirectTermiosRestoreAddsOnlyTheKernelsPendingInputBit() throws Exception {
    SandboxExecResult result = TestProcesses.run(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        """
        import os,pty,termios,tty
        master,slave=pty.openpty()
        before=termios.tcgetattr(slave)
        tty.setraw(slave)
        termios.tcsetattr(slave,termios.TCSANOW,before)
        after=termios.tcgetattr(slave)
        assert after[3] ^ before[3] == termios.PENDIN
        after[3] &= ~termios.PENDIN
        assert after == before
        os.close(slave)
        os.close(master)
        """));
    assertThat(result.exitCode())
        .isZero();
  }

  @Test
  void theKernelBindsAll104PathBytesWhilePythonReservesOneForItsTerminator() throws Exception {
    String script =
        """
        import ctypes,errno,os,socket
        directory=os.fsencode(os.environ['WARDEN_SOCKET_DIR'])
        room=104-len(directory)-1
        assert room>1
        libc=ctypes.CDLL('/usr/lib/libSystem.B.dylib',use_errno=True)
        path=directory+b'/'+b'r'*room
        address=ctypes.create_string_buffer(bytes([106,socket.AF_UNIX])+path,106)
        raw=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
        assert libc.bind(raw.fileno(),address,106)==0,ctypes.get_errno()
        ordinary=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
        ordinary.bind(directory+b'/'+b'p'*(room-1))
        rejected=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
        try:
            rejected.bind(directory+b'/'+b'q'*room)
            raise AssertionError('Python accepted 104 bytes')
        except OSError as error:
            assert 'AF_UNIX path too long' in str(error),error
        print('kernel=104 python=103 room=%d'%room)
        """;
    var request = runtimeRequest("address.log", List.of("/opt/homebrew/bin/python3", "-I", "-c", script));
    try (var process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request)) {
      assertThat(process.waitFor(java.time.Duration.ofSeconds(3)))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    assertThat(Files.readString(request.logFile()
        .toPath()))
        .contains("kernel=104 python=103");
  }

  @Test
  void theReallocatedPtyNameCarriesTheNewDeviceInode() throws Exception {
    SandboxExecResult result = TestProcesses.run(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        """
        import os,pty
        seen={}
        reused=0
        for sample in range(30):
            master,slave=pty.openpty()
            name=os.ttyname(slave)
            identity=(os.fstat(slave).st_dev,os.fstat(slave).st_ino,os.fstat(slave).st_rdev)
            if name in seen:
                assert identity != seen[name],(name,identity)
                reused+=1
            seen[name]=identity
            os.close(slave)
            os.close(master)
        assert reused>0
        """));
    assertThat(result.exitCode())
        .isZero();
  }

  @Test
  void theExitedPayloadKeepsItsKernelIdentityUntilClose() throws Exception {
    var request = runtimeRequest("identity.log", List.of("/usr/bin/true"));
    long pid;
    try (var process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request)) {
      pid = process.pid();
      assertThat(process.waitFor(java.time.Duration.ofSeconds(3)))
          .isTrue();
      assertThat(process.isAlive())
          .isFalse();
      assertThat(TestProcesses.run(List.of("/bin/ps", "-o", "stat=", "-p", Long.toString(pid)))
          .output())
          .contains("Z");
    }
    assertThat(ProcessHandle.of(pid)
        .map(ProcessHandle::isAlive)
        .orElse(false))
        .isFalse();
  }

  @Test
  void closingAnEstablishedGroupNeverNeedsAnotherProcess() throws Exception {
    var request = runtimeRequest("no-fork.log", List.of("/bin/sh", "-c", "trap '' TERM; exec /bin/sleep 60"));
    var process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request);
    String previous = System.getProperty(ProcessStartPolicy.PROPERTY);
    try {
      System.setProperty(ProcessStartPolicy.PROPERTY, ProcessStartPolicy.REFUSE);
      process.close();
      assertThat(process.isAlive())
          .isFalse();
    } finally {
      if (previous == null) {
        System.clearProperty(ProcessStartPolicy.PROPERTY);
      } else {
        System.setProperty(ProcessStartPolicy.PROPERTY, previous);
      }
      process.close();
    }
  }

  private SandboxLaunchRequest runtimeRequest(String output, List<String> command) {
    return SandboxLaunchRequest.command(command)
        .sandboxRoot(temporary)
        .filesystemRule(dev.marcinromanowski.warden.api.FilesystemRule.allow(
            dev.marcinromanowski.warden.api.RulePath.tree(Path.of("/")), "runtime control",
            dev.marcinromanowski.warden.api.AccessKind.READ, dev.marcinromanowski.warden.api.AccessKind.WRITE,
            dev.marcinromanowski.warden.api.AccessKind.EXECUTE))
        .timeouts(dev.marcinromanowski.warden.api.SandboxTimeouts.defaults()
            .withGracefulShutdown(java.time.Duration.ofMillis(200)))
        .logFile(temporary.resolve(output)
        .toFile())
        .build();
  }

  @Test
  void theInheritedTerminalLetsTheRealLauncherPayloadSetRawMode() throws Exception {
    Path marker = temporary.resolve("raw");
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), SessionSocketTerminalMain.class.getName(),
        temporary.toString(), marker.toString());
    SandboxExecResult result = PseudoTerminal.run(temporary, command);
    assertThat(result.exitCode())
        .isZero();
    assertThat(marker)
        .hasContent("raw-set\n");
  }
}
