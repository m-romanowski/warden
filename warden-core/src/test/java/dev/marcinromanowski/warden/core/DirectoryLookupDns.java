package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

final class DirectoryLookupDns implements AutoCloseable {

  static final String ADDRESS = "192.0.2.37";
  private final Path workspace;
  private final String zone = "warden-" + UUID.randomUUID() + ".invalid";
  private final Path resolver = Path.of("/private/etc/resolver", zone);
  private final Process server;
  private String setup;
  private boolean installed;
  private boolean madeDirectory;

  DirectoryLookupDns(Path workspace) throws IOException {
    this.workspace = workspace;
    Path script = workspace.resolve("dns.py");
    try (var source = getClass()
        .getResourceAsStream("/directory-lookup/dns.py")) {
      Files.copy(source, script);
    }
    server = TestProcesses.startLogging(List.of(PayloadPtyTestSupport.python(), "-I", script.toString(), workspace.toString(), zone),
        workspace.resolve("dns.log"));
    try {
      MonotonicDeadline deadline = MonotonicDeadline.after(Duration.ofSeconds(10));
      Path port = workspace.resolve("dns-port");
      while (!Files.exists(port) && server.isAlive() && deadline.ahead()) {
        SandboxedPayloadRows.pause(Duration.ofMillis(10));
      }
      assertThat(port)
          .exists();
      Path config = Files.writeString(workspace.resolve("resolver"), "nameserver 127.0.0.1\nport " + Files.readString(port)
          + "\ntimeout 1\n");
      madeDirectory = !Files.exists(resolver.getParent());
      SandboxExecResult directory = TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/bin/mkdir", "-p", "/private/etc/resolver"));
      SandboxExecResult installation = TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/bin/install", "-m", "644",
          config.toString(), resolver.toString()));
      installed = installation.exitCode() == 0;
      madeDirectory = madeDirectory && directory.exitCode() == 0;
      setup = "directory=" + directory + " resolver=" + installation;
    } catch (IOException | RuntimeException | Error failure) {
      close();
      throw failure;
    }
  }

  String name(String label) {
    return label + "." + zone;
  }

  String diagnostics() throws IOException {
    return setup + " queries=" + Files.readString(workspace.resolve("dns.log"));
  }

  boolean answered(String name) throws IOException {
    return Files.readString(workspace.resolve("dns.log"))
        .contains("query " + name + " type=1");
  }

  @Override
  public void close() throws IOException {
    try {
      if (installed) {
        SandboxExecResult removed = TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/bin/rm", "-f", resolver.toString()));
        assertThat(removed.exitCode())
            .isZero();
      }
      if (madeDirectory) {
        SandboxExecResult removed = TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/bin/rmdir", resolver.getParent()
            .toString()));
        assertThat(removed.exitCode())
            .isZero();
      }
    } finally {
      server.destroyForcibly();
      try {
        assertThat(server.waitFor(10, TimeUnit.SECONDS))
            .isTrue();
      } catch (InterruptedException failure) {
        Thread.currentThread()
            .interrupt();
        throw new IOException("Interrupted ending the loopback DNS fixture", failure);
      }
    }
  }

}
