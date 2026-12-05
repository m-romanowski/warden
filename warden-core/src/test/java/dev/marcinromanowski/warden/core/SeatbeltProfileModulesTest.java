package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SeatbeltProfileModulesTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final Pattern NAMED_UID = Pattern.compile("warden-seatbelt-profiles?-(\\d+)");

  @TempDir
  private Path scratchParameter;

  @Test
  void profileIsGeneratedWithTheLaunchingUidInJvmHoldingJavaBaseAlone() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    int uid = (int) Files.getAttribute(Files.createFile(scratch.resolve("owned")), "unix:uid", LinkOption.NOFOLLOW_LINKS);

    List<String> output = generatedIn(scratch, "--limit-modules", "java.base");
    List<String> control = generatedIn(scratch, "--limit-modules", "java.base,jdk.security.auth");

    assertThat(output)
        .contains("uid " + uid);
    assertThat(control)
        .contains("uid " + uid);
  }

  private static List<String> generatedIn(Path scratch, String option, String modules) throws IOException {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), "-XX:-UsePerfData", "--enable-native-access=ALL-UNNAMED", option, modules, "-Djava.io.tmpdir=" + scratch,
        "-cp", System.getProperty("java.class.path"), SeatbeltProfileModulesTest.class.getName());
    SandboxExecResult result = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), LIMIT, command);
    String reported = "exit " + result.exitCode() + "\n" + result.output();
    return List.of(reported.split("\n"));
  }

  static void main(String[] arguments) throws IOException {
    Path directory = Path.of(System.getProperty("java.io.tmpdir"));
    try (SecureDirectoryStream<Path> handle = (SecureDirectoryStream<Path>) Files.newDirectoryStream(directory)) {
      Matcher named = NAMED_UID.matcher(SeatbeltProfileGenerator.generate(List.of(), 9, Optional.empty(),
          SeatbeltServiceGrants.DECIDED, new SeatbeltFilePlace(directory, LaunchingUser.ownerOfProbeIn(handle, directory))));
      System.out.println(named.find() ? "uid " + named.group(1) : "no uid named");
    }
  }
}
