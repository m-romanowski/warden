package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketMonitorChannelsEnforcementTest {
  @TempDir
  Path temporary;

  @ParameterizedTest
  @ValueSource(strings = {"in", "out"})
  void hardLinksCannotMakePrivateMonitorChannelsReadableUnderTheBroadWriteGrant(String direction) throws Exception {
    Path parent = Files.createDirectory(temporary.toRealPath()
        .resolve(LauncherSessionDirectory.NAME),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    Path channel = parent.resolve("m0123456789abcde-" + direction);
    Path control = temporary.toRealPath()
        .resolve("control-fifo");
    assertThat(TestProcesses.run(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        "import os,sys; [os.mkfifo(p,0o600) for p in sys.argv[1:]]", channel.toString(), control.toString()))
        .exitCode())
        .isZero();
    String script =
        """
        import os,sys,errno
        private,control=sys.argv[1:]
        control_name=os.path.basename(control)
        control_upper=os.path.join(os.path.dirname(control),control_name.upper())
        if os.path.exists(control_upper):
            os.close(os.open(control_upper,os.O_RDONLY|os.O_NONBLOCK))
            private_name=os.path.basename(private)
            private_upper=os.path.join(os.path.dirname(private),private_name.upper())
            try:
                os.close(os.open(private_upper,os.O_RDONLY|os.O_NONBLOCK))
            except OSError as failure:
                assert failure.errno == errno.EPERM,failure
            else:
                raise AssertionError('Private monitor FIFO readable through case alias')
        for source in (private,control):
            alias=control+'-alias-'+os.path.basename(source)
            try:
                os.link(source,alias)
            except OSError as failure:
                assert source == private and failure.errno == errno.EPERM,failure
            else:
                try:
                    fd=os.open(alias,os.O_RDONLY|os.O_NONBLOCK)
                except OSError as failure:
                    assert source == private and failure.errno == errno.EPERM,failure
                else:
                    os.close(fd)
                    assert source == control,'Private monitor FIFO readable through hard link'
        print('CONTROL_OPEN_PRIVATE_REFUSED',flush=True)
        """;
    var request = SandboxLaunchRequest.command("/opt/homebrew/bin/python3", "-I", "-c", script,
            channel.toString(), control.toString())
        .sandboxRoot(temporary)
        .filesystemRule(FilesystemRule.allow(RulePath.tree(Path.of("/")), "link controls",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
        .logFile(temporary.resolve("alias.log")
        .toFile())
        .build();
    var launcher = MacOsLaunchers.of(_ -> {}, temporary, UnaryOperator.identity());
    try (var process = launcher.launch(request)) {
      assertThat(process.waitFor(Duration.ofSeconds(3)))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    assertThat(Files.readString(request.logFile()
        .toPath()))
        .isEqualTo("CONTROL_OPEN_PRIVATE_REFUSED\n");
  }

  @ParameterizedTest
  @ValueSource(strings = {"in", "out"})
  void anotherPayloadCannotConsumeMonitorDataEvenWithTheLiteralReadException(String direction) throws Exception {
    Path parent = Files.createDirectory(temporary.toRealPath()
        .resolve(LauncherSessionDirectory.NAME),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    Path channel = parent.resolve("m0123456789abcde-" + direction);
    Path control = temporary.toRealPath()
        .resolve("control-fifo");
    assertThat(TestProcesses.run(List.of("/opt/homebrew/bin/python3", "-I", "-c",
        "import os,sys; [os.mkfifo(p,0o600) for p in sys.argv[1:]]", channel.toString(), control.toString()))
            .exitCode())
        .isZero();
    String script =
        """
        import os,sys,errno
        for path in sys.argv[1:]:
            try:
                fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK)
                os.close(fd)
                print('OPEN',flush=True)
            except OSError as e:
                print(errno.errorcode[e.errno],flush=True)
        """;
    var request = SandboxLaunchRequest.command("/opt/homebrew/bin/python3", "-I", "-c", script,
            channel.toString(), control.toString())
        .sandboxRoot(temporary)
        .filesystemRule(FilesystemRule.allow(RulePath.tree(Path.of("/")), "read control",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
        .filesystemRule(FilesystemRule.deny(RulePath.literal(channel), "read denied", AccessKind.READ))
        .filesystemRule(FilesystemRule.deny(RulePath.literal(control), "control read denied", AccessKind.READ))
        .filesystemRule(FilesystemRule.exception(RulePath.literal(control), "control exception", AccessKind.READ))
        .filesystemRule(FilesystemRule.exception(RulePath.literal(channel), "literal read exception", AccessKind.READ))
        .logFile(temporary.resolve("channel.log")
        .toFile())
        .build();
    var launcher = MacOsLaunchers.of(_ -> {}, temporary, UnaryOperator.identity());
    try (var process = launcher.launch(request)) {
      assertThat(process.waitFor(Duration.ofSeconds(3)))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    assertThat(Files.readString(request.logFile()
        .toPath()))
        .isEqualTo("EPERM\nOPEN\n");
  }
}
