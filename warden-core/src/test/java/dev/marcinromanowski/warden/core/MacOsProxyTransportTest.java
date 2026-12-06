package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MacOsProxyTransportTest {
  @Test
  void theMacLauncherExposesItsLiveProxyThroughTcpLoopback(@TempDir Path root) throws Exception {
    Path log = root.resolve("proxy-environment");
    var request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(root)
        .logFile(log.toFile())
        .build();
    AtomicInteger bound = new AtomicInteger();
    AtomicReference<Map<String, String>> environment = new AtomicReference<>();
    var launcher = MacOsLaunchers.of(_ -> {}, root, UnaryOperator.identity(),
        (_, _, _) -> {}, (supplied, command, proxyUrl, directory, enroll) -> {
          int port = URI.create(proxyUrl)
              .getPort();
          bound.set(port);
          try (Socket connection = new Socket()) {
            connection.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 500);
          } catch (java.io.IOException failure) {
            throw new java.io.UncheckedIOException(failure);
          }
          ProcessBuilder prepared = OsSandboxedProcessLauncher.processBuilder(supplied, command, proxyUrl, directory);
          environment.set(Map.copyOf(prepared.environment()));
          assertThat(prepared.command())
              .containsExactlyElementsOf(command);
          assertThat(prepared.environment()
              .get(SessionSocketDirectory.ENVIRONMENT_NAME))
              .isEqualTo(directory.toString());
          assertThat(prepared.redirectOutput()
              .file())
              .isEqualTo(supplied.logFile());
          enroll.accept(42);
          return new StubProcess();
        }, new StubDirectoryAcl(), StubMacOsLaunchAccess::new);
    try (var process = launcher.launch(request)) {
      assertThat(process.isAlive())
          .isTrue();
      URI proxy = URI.create(environment.get()
          .get("HTTP_PROXY"));
      assertThat(proxy.getScheme())
          .isEqualTo("http");
      assertThat(proxy.getPort())
          .isEqualTo(bound.get());
      assertThat(InetAddress.getByName(proxy.getHost())
          .isLoopbackAddress())
          .isTrue();
      assertThat(environment.get()
          .get("HTTPS_PROXY"))
          .isEqualTo(proxy.toString());
    }
  }
}
