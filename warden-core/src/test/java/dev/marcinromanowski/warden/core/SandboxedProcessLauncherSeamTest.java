package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.File;
import java.io.IOException;
import java.net.BindException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SandboxedProcessLauncherSeamTest {

  private static final String PROXY_URL = "http://127.0.0.1:18080";
  private static final int HELD_CONNECT_MILLIS = 2_000;

  @Test
  void theMacOsLauncherReplacesTheInheritedEnvironmentRatherThanAddingToIt(@TempDir Path tempDirParameter) {
    Map<String, String> processEnvironment = childEnvironment(PayloadEnvironment.MACOS, tempDirParameter);

    assertThat(processEnvironment)
        .containsEntry("PATH", "/usr/bin:/bin")
        .containsEntry("CALLER_MARKER", "kept")
        .doesNotContainKeys("No_Proxy", "SOCKS_PROXY");
  }

  @Test
  void theLinuxLauncherReplacesTheInheritedEnvironmentRatherThanAddingToIt(@TempDir Path tempDirParameter) {
    Map<String, String> processEnvironment = childEnvironment(PayloadEnvironment.LINUX, tempDirParameter);

    assertThat(processEnvironment)
        .containsEntry("PATH", "/usr/bin:/bin")
        .containsEntry("CALLER_MARKER", "kept")
        .doesNotContainKeys("No_Proxy", "SOCKS_PROXY");
  }

  @Test
  void theMacOsLauncherNamesTheLoopbackItWasGivenAndHoldsItsPortWithoutListeningOnEveryOther(@TempDir Path tempDirParameter)
      throws Exception {
    InetAddress ipv6Loopback = InetAddress.getByName("::1");
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), line -> {
    }, ipv6Loopback);
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(tempDirParameter.toRealPath())
        .logFile(new File(tempDirParameter.toFile(), "launch.log"))
        .build();

    try (SandboxProxyServer proxy = launcher.startProxy(request, ProxySinks.over(_ -> {}))) {
      try (Socket overIpv6 = new Socket(ipv6Loopback, proxy.port())) {
        assertThat(overIpv6.isConnected())
            .isTrue();
      }
      InetAddress ipv4Loopback = InetAddress.getByName("127.0.0.1");
      assertThat(connectsWithin(ipv4Loopback, proxy.port()))
          .isFalse();
      assertThat(bindsAt(ipv4Loopback, proxy.port()))
          .isFalse();
      assertThat(launcher.childProxyUrl(proxy))
          .isEqualTo("http://[0:0:0:0:0:0:0:1]:" + proxy.port());
    }
  }

  private static boolean connectsWithin(InetAddress address, int port) throws IOException {
    try (Socket socket = new Socket()) {
      socket.connect(new InetSocketAddress(address, port), HELD_CONNECT_MILLIS);
      return true;
    } catch (ConnectException | SocketTimeoutException notConnected) {
      return false;
    }
  }

  private static boolean bindsAt(InetAddress address, int port) throws IOException {
    try (ServerSocketChannel another = ServerSocketChannel.open(StandardProtocolFamily.INET)) {
      another.bind(new InetSocketAddress(address, port));
      return true;
    } catch (BindException held) {
      return false;
    }
  }

  private static Map<String, String> childEnvironment(ProxyVariables proxyVariables, Path directory) {
    SandboxLaunchRequest request = SandboxLaunchRequest.command("never-started")
        .sandboxRoot(directory)
        .logFile(new File(directory.toFile(), "launch.log"))
        .environment(Map.of("CALLER_MARKER", "kept"))
        .build();
    ProcessBuilder builder = BwrapSandboxedProcessLauncher.processBuilder(request, List.of("never-started"));
    builder.environment()
        .clear();
    builder.environment()
        .putAll(inheritedEnvironment());
    return PayloadEnvironment.given(builder, request, proxyVariables, PROXY_URL)
        .environment();
  }

  private static Map<String, String> inheritedEnvironment() {
    Map<String, String> environment = new HashMap<>();
    environment.put("PATH", "/usr/bin:/bin");
    environment.put("No_Proxy", "*");
    environment.put("SOCKS_PROXY", "socks5h://elsewhere.example:1080");
    return environment;
  }
}
