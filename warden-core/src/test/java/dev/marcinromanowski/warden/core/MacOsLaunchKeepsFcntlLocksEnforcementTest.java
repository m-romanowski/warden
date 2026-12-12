package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsLaunchKeepsFcntlLocksEnforcementTest {

  @TempDir
  private Path temporary;

  @Test
  void fcntlLockOfTheLaunchingJvmIsHeldWhileTheSessionRunsAndAfterItsCloseUntilItIsReleased() throws Exception {
    Path scratch = temporary.toRealPath();
    Path locked = scratch.resolve("locked");
    Path results = Files.createDirectory(scratch.resolve("results"));
    List<String> probes = new ArrayList<>();
    try (FileChannel channel = FileChannel.open(locked, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
      final FileLock lock = channel.lock();
      probes.add("before " + probe(locked, results.resolve("before")));
      SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), _ -> {})
          .launch(SandboxedPayloadRows.request(scratch, "session", List.of("/bin/sleep", "30"), SandboxedPayloadRows.freePort()));
      try {
        probes.add("running " + probe(locked, results.resolve("running")));
      } finally {
        process.close();
      }
      probes.add("closed " + probe(locked, results.resolve("closed")));
      lock.release();
      probes.add("released " + probe(locked, results.resolve("released")));
    }

    assertThat(probes)
        .containsExactly("before held", "running held", "closed held", "released free");
  }

  private static String probe(Path locked, Path result) throws IOException {
    var run = TestProcesses.run(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), FcntlLockProbeMain.class.getName(), locked.toString(),
        result.toString()));
    String written = Files.exists(result) ? Files.readString(result) : "";
    return run.exitCode() == 0 && written.endsWith("\n") ? written.substring(0, written.length() - 1)
        : "no result line, exit " + run.exitCode() + ", wrote \"" + written + "\", printed " + run.output();
  }
}
