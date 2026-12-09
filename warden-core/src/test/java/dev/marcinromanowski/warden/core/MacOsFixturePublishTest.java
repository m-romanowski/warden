package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MacOsFixturePublishTest {

  @TempDir
  private Path scratch;

  @Test
  void isolationVictimPutsItsDirectoryUnderItsNameOnlyByaRenameOfaWholeOne() throws Exception {
    Path root = root();
    Path signals = Files.createDirectory(root.resolve("signals"));
    Files.createFile(signals.resolve("go-b"));
    Path sockets = Files.createDirectory(root.resolve("sockets"));

    List<String> events = audited(signals, "session-isolation-probe.py", sockets, "victim", root.toString(), "stream");

    assertPublished(events, signals, "directory-b");
  }

  @Test
  void crossJvmVictimPutsItsDirectoryUnderItsNameOnlyByaRenameOfaWholeOne() throws Exception {
    Path root = root();
    Path signals = Files.createDirectory(root.resolve("signals"));
    Files.createFile(signals.resolve("victim-stop"));
    Path sockets = Files.createDirectory(root.resolve("sockets"));

    List<String> events = audited(signals, "cross-jvm-probe.py", sockets, "victim", root.toString());

    assertPublished(events, signals, "victim-directory");
  }

  @Test
  void embeddedRunnerAndItsObserverPutEachFileTheyHandOverUnderItsNameOnlyByaRenameOfaWholeOne() throws Exception {
    Path root = root();
    Files.createFile(root.resolve("payload.pid"));
    Files.createFile(root.resolve("closed"));

    List<String> events = audited(root, "embedded-runner.py", null, root.toString(), "pty-check", "/bin/sh", "-c",
        "until [ -e '" + root.resolve("embedded-after") + "' ]; do /bin/sleep 0.01; done");

    assertPublished(events, root, "embedded.pid", "embedded-before", "observer.pid", "embedded-after");
  }

  @Test
  void attachedDescendantPutsItsPidUnderItsNameOnlyByaRenameOfaWholeOne() throws Exception {
    Path root = root();
    Path signals = Files.createDirectory(root.resolve("signals"));
    Path sockets = Files.createDirectory(root.resolve("sockets"));
    Path fixtures = Files.createDirectories(scratch.resolve("fixtures"));
    copy("session-isolation-probe.py", fixtures);
    copy("published-files-audit.py", fixtures);
    String driverSource =
        """
        import runpy,sys
        child=runpy.run_path(sys.argv[1],run_name='fixture')['ATTACHED_CHILD']
        sys.argv=['attached-child']+sys.argv[2:]
        exec(compile(child,'attached-child','exec'),{'__name__':'__main__'})
        """;
    Path driver = Files.writeString(fixtures.resolve("attached-child.py"), driverSource);
    Path report = scratch.resolve("report");
    Process child = TestProcesses.start(List.of(PayloadPtyTestSupport.python(), "-I", "-B",
        fixtures.resolve("published-files-audit.py")
            .toString(), report.toString(), signals.toString(), driver.toString(),
        fixtures.resolve("session-isolation-probe.py")
            .toString(), "false", sockets.toString(), signals.resolve("descendant")
            .toString()));
    try {
      long deadline = System.nanoTime() + java.time.Duration.ofSeconds(10)
          .toNanos();
      while (!Files.exists(signals.resolve("descendant")) && child.isAlive() && System.nanoTime() < deadline) {
        Thread.sleep(5);
      }
    } finally {
      TestProcesses.killProcessGroup(child);
    }
    String audit = Files.readString(report);
    System.out.println("OBSERVED audit\n" + audit);

    assertPublished(audit.lines()
        .distinct()
        .toList(), signals, "descendant");
  }

  private Path root() throws IOException {
    return Files.createDirectory(scratch.resolve("r"))
        .toRealPath();
  }

  private List<String> audited(Path watched, String script, Path sockets, String... arguments) throws IOException {
    Path fixtures = Files.createDirectories(scratch.resolve("fixtures"));
    copy(script, fixtures);
    copy("published-files-audit.py", fixtures);
    Path report = scratch.resolve("report");
    List<String> argv = new ArrayList<>(List.of("/usr/bin/env"));
    if (sockets != null) {
      argv.add("WARDEN_SOCKET_DIR=" + sockets);
    }
    argv.addAll(List.of(PayloadPtyTestSupport.python(), "-I", "-B", fixtures.resolve("published-files-audit.py")
        .toString(), report.toString(), watched.toString(), fixtures.resolve(script)
        .toString()));
    argv.addAll(List.of(arguments));
    SandboxExecResult result = TestProcesses.run(argv);
    String audit = Files.readString(report);
    System.out.println("OBSERVED exit " + result.exitCode() + " output " + result.output() + " audit\n" + audit);
    return audit.lines()
        .distinct()
        .toList();
  }

  private static void assertPublished(List<String> events, Path directory, String... names) {
    for (String name : names) {
      assertThat(events)
          .contains("write " + name + ".next", "rename " + name + ".next " + name)
          .doesNotContain("write " + name);
      assertThat(directory.resolve(name))
          .isNotEmptyFile();
    }
  }

  private void copy(String name, Path directory) throws IOException {
    try (InputStream source = getClass()
        .getResourceAsStream("/unix-sockets/" + name)) {
      Files.copy(source, directory.resolve(name));
    }
  }
}
