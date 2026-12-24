package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@KernelTest
@EnabledOnOs(OS.LINUX)
class ExceptionAncestorParserTimingEnforcementTest {

  @ParameterizedTest
  @CsvSource({"1,true", "10,true", "100,true", "100,false"})
  void recordsParserWallTimeForDistinctParents(int count, boolean exceptions, @TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files")
    ));
    for (int index = 0; index < count; index++) {
      Path parent = Files.createDirectory(workspace.resolve("fixture-" + index));
      Path fixture = Files.writeString(parent.resolve(".env"), "FAKE-DECOY-NOT-REAL");
      rules.add(exceptions
          ? FilesystemRule.exception(RulePath.literal(fixture), "fixture", AccessKind.READ)
          : FilesystemRule.denyRead(RulePath.literal(fixture), "denied fixture"));
    }
    Path profile = Files.writeString(raw.resolve("profile"), AppArmorProfileGenerator.generate("exception-timing", rules));
    long start = System.nanoTime();
    SandboxExecResult result = TestProcesses.run(List.of("/usr/sbin/apparmor_parser", "-Q", "-K", profile.toString()));
    long elapsed = System.nanoTime() - start;

    assertThat(result.exitCode())
        .isZero();
    System.out.println("OBSERVED exceptions=" + exceptions + " count=" + count
        + " profile-bytes=" + Files.size(profile) + " parser-wall-ns=" + elapsed);
  }
}
