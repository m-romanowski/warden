package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltPayloadInheritanceEnforcementTest {

  private static final Duration CHILD_LIMIT = Duration.ofSeconds(60);
  private static final String NONE = "[]";
  private static final String RAW = "\\377" + InheritanceDecoys.LISTED_VALUE;
  private static final byte INVALID_BYTE = (byte) 0xFF;
  private static final String LAUNCHD_VARIABLE = "WARDEN_ROW_LAUNCHD";
  private static final String LAUNCHCTL = "/bin/launchctl";

  @TempDir
  private Path scratch;

  @Test
  void payloadHoldsTheListedVariablesOfTheJvmThenTheCallersThenTheProxySetAndNothingElse() throws Exception {
    Path root = root("exact");
    Map<String, String> jvm = new LinkedHashMap<>(InheritanceDecoys.listed(root));
    jvm.putAll(InheritanceDecoys.unlisted());
    Map<String, String> reported = child(jvm, List.of(), root, SeatbeltInheritanceProbe.EXACT);

    assertThat(reported)
        .containsEntry("jvm-lacks", NONE)
        .containsEntry("child-lacks", NONE)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", NONE);
  }

  @Test
  void valueOfListedNameNoCharsetDecodesArrivesWithTheJvmsOwnBytes() throws Exception {
    Path root = root("raw");
    Map<String, String> reported = child(InheritanceDecoys.listed(root), List.of("export USER=\"$(printf '" + RAW + "')\""), root,
        SeatbeltInheritanceProbe.VALUES, "USER");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("USER", rawHash());
  }

  @Test
  void emptyValueOfListedNameArrivesEmptyAndListedNameTheJvmLacksIsAbsent() throws Exception {
    Path root = root("empty");
    Map<String, String> jvm = InheritanceDecoys.listed(root);
    jvm.put("COLORTERM", "");
    jvm.remove("LC_TIME");
    Map<String, String> reported = child(jvm, List.of(), root, SeatbeltInheritanceProbe.VALUES, "COLORTERM", "LC_TIME");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("COLORTERM", PayloadParityProbe.hash(new byte[0]))
        .containsEntry("LC_TIME", "absent");
  }

  @Test
  void namedVariableArrivesWithTheJvmsOwnBytesOrEmptyAndNeitherItsTwinNorOneTheJvmLacksArrives() throws Exception {
    Path root = root("named");
    Map<String, String> jvm = InheritanceDecoys.listed(root);
    jvm.put("ROW_EMPTY", "");
    jvm.put(PayloadParityProbe.NAMED, "ROW_RAW,ROW_EMPTY,ROW_LACKED");
    List<String> exports = List.of("export ROW_RAW=\"$(printf '" + RAW + "')\"", "export ROW_RAW_TWIN=\"$ROW_RAW\"");
    Map<String, String> reported = child(jvm, exports, root, SeatbeltInheritanceProbe.VALUES, "ROW_RAW", "ROW_EMPTY", "ROW_RAW_TWIN",
        "ROW_LACKED", "LOGNAME");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("ROW_RAW", rawHash())
        .containsEntry("LOGNAME", PayloadParityProbe.hash(InheritanceDecoys.LISTED_VALUE.getBytes(StandardCharsets.US_ASCII)))
        .containsEntry("ROW_EMPTY", PayloadParityProbe.hash(new byte[0]))
        .containsEntry("ROW_RAW_TWIN", "absent")
        .containsEntry("ROW_LACKED", "absent");
  }

  @Test
  void variableOfTheUsersLaunchdReachesNoPayloadThroughLaunchctl() throws Exception {
    Path root = root("launchd");
    Path log = scratch.resolve("launchd.log");
    SandboxExecResult set = TestProcesses.run(List.of(LAUNCHCTL, "setenv", LAUNCHD_VARIABLE, InheritanceDecoys.JVM_VALUE));
    SandboxExecResult outside;
    try {
      outside = TestProcesses.run(List.of(LAUNCHCTL, "getenv", LAUNCHD_VARIABLE));
      SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", LAUNCHCTL + " help > /dev/null 2>&1;"
          + " echo help=$?; " + LAUNCHCTL + " getenv " + LAUNCHD_VARIABLE + "; echo getenv=$?; echo answered")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(log.toFile());
      ServiceRoutes.workspaceRules(root)
          .forEach(builder::filesystemRule);
      try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
          .launch(builder.build())) {
        assertThat(process.waitFor(CHILD_LIMIT))
            .isTrue();
      }
    } finally {
      TestProcesses.run(List.of(LAUNCHCTL, "unsetenv", LAUNCHD_VARIABLE));
    }

    assertThat(set.exitCode())
        .isZero();
    assertThat(outside.output())
        .contains(InheritanceDecoys.JVM_VALUE);
    assertThat(Files.readString(log))
        .contains("help=0\n", "getenv=0\nanswered")
        .doesNotContain(InheritanceDecoys.JVM_VALUE);
  }

  private static String rawHash() {
    byte[] text = InheritanceDecoys.LISTED_VALUE.getBytes(StandardCharsets.US_ASCII);
    byte[] raw = new byte[text.length + 1];
    raw[0] = INVALID_BYTE;
    System.arraycopy(text, 0, raw, 1, text.length);
    return PayloadParityProbe.hash(raw);
  }

  private static Map<String, String> child(Map<String, String> jvm, List<String> exports, Path root, String scenario, String... more)
      throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i"));
    jvm.forEach((name, value) -> command.add(name + "=" + value));
    if (!exports.isEmpty()) {
      command.addAll(List.of("/bin/sh", "-c", String.join("\n", exports) + "\nexec \"$@\"", "sh"));
    }
    command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        SeatbeltInheritanceProbe.class.getName(), scenario, root.toString()));
    command.addAll(List.of(more));
    SandboxExecResult child = TestProcesses.completed(TestProcesses.start(command, root, Map.of()), CHILD_LIMIT, command);
    Map<String, String> reported = PayloadParityProbe.reported(child.output());
    System.out.println("OBSERVED " + scenario + " child exit " + child.exitCode() + " " + reported);
    return reported;
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }
}
