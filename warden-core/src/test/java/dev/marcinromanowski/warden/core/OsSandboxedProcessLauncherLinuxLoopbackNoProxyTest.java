package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxLoopbackNoProxyTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final int NOTHING_ACCEPTED_MILLIS = 500;
  private static final int CHILD_OWN_PORT = 28080;

  @Test
  void loopbackNoProxyListOrProxyVariableNamingHostLoopbackReachesOnlyTheChildsOwnNamespace(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile("warden-linux-loopback-no-proxy-", ".log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    try (
        ServerSocket hostV4 = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        ServerSocket hostV6 = new ServerSocket(0, 1, InetAddress.getByName("::1"))
    ) {
      String noProxy = "localhost,127.0.0.1,::1";
      String script = "export NO_PROXY='" + noProxy + "' no_proxy='" + noProxy + "';"
          + " printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 3\\r\\n\\r\\nown' > \"$PWD/response.http\";"
          + " socat TCP-LISTEN:" + CHILD_OWN_PORT + ",bind=127.0.0.1,reuseaddr,fork"
          + " \"SYSTEM:cat $PWD/response.http; cat >/dev/null\" & sleep 1;"
          + " curl -s -m 3 http://127.0.0.1:" + CHILD_OWN_PORT + "/; echo \" OWN_EXIT:$?\";"
          + " curl -s -o /dev/null -m 3 http://127.0.0.1:" + hostV4.getLocalPort() + "/; echo HOST_V4_EXIT:$?;"
          + " curl -s -o /dev/null -m 3 http://localhost:" + hostV4.getLocalPort() + "/; echo HOST_NAME_EXIT:$?;"
          + " curl -s -o /dev/null -m 3 -g http://[::1]:" + hostV6.getLocalPort() + "/; echo HOST_V6_EXIT:$?;"
          + " curl -s -o /dev/null -m 3 -w 'BRIDGE:%{http_code}\\n' -H 'Host: example.com'"
          + " http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT + "/;"
          + " env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u NO_PROXY -u no_proxy"
          + " ALL_PROXY=http://127.0.0.1:" + hostV4.getLocalPort()
          + " all_proxy=http://127.0.0.1:" + hostV4.getLocalPort()
          + " curl -s -o /dev/null -m 3 http://example.com/; echo ALL_PROXY_EXIT:$?;"
          + " kill %1 2>/dev/null; true";
      SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
          .sandboxRoot(workspaceRoot)
          .workingDirectory(workspaceRoot.toFile())
          .filesystemRule(
              FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ, AccessKind.WRITE)
          )
          .logFile(logFile.toFile())
          .build();

      try (
          SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
              .launch(request)
      ) {
        boolean finished = process.waitFor(LAUNCH_TIMEOUT);
        String output = Files.readString(logFile);
        assertThat(new LaunchCompletion(finished, output))
            .hasFieldOrPropertyWithValue("finished", true);
        assertThat(output)
            .contains("own OWN_EXIT:0")
            .contains("HOST_V4_EXIT:7")
            .contains("HOST_NAME_EXIT:7")
            .contains("HOST_V6_EXIT:7")
            .contains("ALL_PROXY_EXIT:7")
            .containsPattern("BRIDGE:(403|502)");
      }
      hostV4.setSoTimeout(NOTHING_ACCEPTED_MILLIS);
      hostV6.setSoTimeout(NOTHING_ACCEPTED_MILLIS);
      assertThatThrownBy(hostV4::accept)
          .isInstanceOf(SocketTimeoutException.class);
      assertThatThrownBy(hostV6::accept)
          .isInstanceOf(SocketTimeoutException.class);
    } finally {
      Files.deleteIfExists(logFile);
    }
  }
}
