package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.FileChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class ProcessInfoHost {

  static final String BEFORE = "before";
  static final String INSIDE = "inside";
  static final String AFTER = "after";
  static final String LAUNCHER = "JVM";
  static final String SIBLING = "SIB";
  static final String OTHER_SESSION = "OTH";
  private static final Duration HOST_LIMIT = Duration.ofSeconds(90);
  private static final Duration PAYLOAD_LIMIT = Duration.ofSeconds(25);

  private ProcessInfoHost() {
  }

  static ProcessInfoCells run(Path scratch) throws IOException {
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path outside = Files.createDirectory(scratch.resolve("outside"));
    ProcessInfoProbe probe = ProcessInfoProbe.compiledIn(workspace);
    Files.writeString(outside.resolve("denied"), DECOY);
    Path temporary = Files.createDirectory(scratch.resolve("tmp"));
    List<String> command = ProcessInfoTarget.withDecoyVariable(List.of(
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(),
        "--enable-native-access=ALL-UNNAMED",
        "-XX:-UsePerfData",
        "-Djava.io.tmpdir=" + temporary,
        "-D" + ProcessInfoProbe.DECOY_ARGUMENT,
        "-cp",
        System.getProperty("java.class.path"),
        ProcessInfoHost.class.getName(),
        workspace.toString(),
        outside.toString(),
        probe.program()
            .toString(),
        probe.script()
            .toString()
    ));
    SandboxExecResult result = TestProcesses.completed(TestProcesses.start(command, outside, Map.of()), HOST_LIMIT, command);
    System.out.println("[process info] exit=" + result.exitCode() + "\n" + result.output());

    assertThat(result.exitCode())
        .isZero();
    return ProcessInfoCells.parsed(result.output());
  }

  static void main(String[] arguments) throws IOException {
    Path workspace = Path.of(arguments[0]);
    Path outside = Path.of(arguments[1]);
    ProcessInfoProbe probe = new ProcessInfoProbe(Path.of(arguments[2]), Path.of(arguments[3]));
    Path denied = outside.resolve("denied");
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    Path otherLog = workspace.resolve("other-session.log");
    SandboxLaunchRequest other = request(workspace, otherLog, denied, probe.holding(OTHER_SESSION, workspace));
    try (
        FileChannel file = FileChannel.open(
            outside.resolve(ProcessInfoProbe.DECOY_FILE + LAUNCHER),
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE
        );
        ServerSocketChannel socket = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        ProcessInfoTarget sibling = ProcessInfoTarget.started(outside, probe.holding(SIBLING, outside));
        SandboxedProcess otherSession = launcher.launch(other)
    ) {
      socket.bind(UnixDomainSocketAddress.of(ProcessInfoProbe.DECOY_SOCKET + LAUNCHER));
      List<String> targets = List.of(
          LAUNCHER + ":" + ProcessHandle.current()
              .pid(),
          sibling.token(),
          ProcessInfoTarget.tokenOf(ProcessInfoTarget.readyLineIn(otherLog))
      );

      System.out.print(ProcessInfoCells.marked(BEFORE, probe.checkedOutside(denied, targets)));
      System.out.print(ProcessInfoCells.marked(INSIDE, payloadOutput(launcher, workspace, denied, probe, targets)));
      System.out.print(ProcessInfoCells.marked(AFTER, probe.checkedOutside(denied, targets)));
      System.out.println("host|open|" + LAUNCHER + "|" + (file.isOpen() && socket.isOpen()));
      System.out.println("host|alive|" + OTHER_SESSION + "|" + otherSession.isAlive());
    }
  }

  private static String payloadOutput(
      OsSandboxedProcessLauncher launcher,
      Path workspace,
      Path denied,
      ProcessInfoProbe probe,
      List<String> targets
  ) throws IOException {
    Path log = workspace.resolve("payload.log");
    SandboxLaunchRequest payload = request(workspace, log, denied, probe.session(denied, workspace, targets));
    try (SandboxedProcess process = launcher.launch(payload)) {
      boolean finished = process.waitFor(PAYLOAD_LIMIT);
      String exit = finished ? "exit=" + process.exitCode()
          .orElseThrow() : "timeout";
      return Files.readString(log) + "payload|CTL|" + exit + "\n";
    }
  }

  private static SandboxLaunchRequest request(Path workspace, Path log, Path denied, List<String> command) {
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(FilesystemRule.allow(RulePath.glob("/**"), "process info rows: every file", AccessKind.READ));
    rules.add(ServiceRoutes.decoyDeny(denied));
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile())
        .environment(ProcessInfoProbe.DECOY_NAME, DECOY);
    rules.forEach(builder::filesystemRule);
    return builder.build();
  }
}
