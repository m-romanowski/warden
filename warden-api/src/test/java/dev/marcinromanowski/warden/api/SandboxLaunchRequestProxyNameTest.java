package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxLaunchRequestProxyNameTest {

  @ParameterizedTest
  @ValueSource(strings = {
      "HTTP_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "ftp_proxy", "Ftp_Proxy", "hTtP_pRoXy",
      "NODE_USE_ENV_PROXY", "SOCKS_PROXY"
  })
  void theCanonicalConstructorRefusesProxySettingNamingTheVariable(String name) {
    assertThatThrownBy(() -> requestWith(Map.of(name, "http://elsewhere.example:3128")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(name);
  }

  @ParameterizedTest
  @ValueSource(strings = {"HTTP_PROXY", "No_Proxy_Override_PROXY", "all_proxy"})
  void theBuilderRefusesProxySettingThroughTheSameConstructor(String name) {
    assertThatThrownBy(() -> SandboxLaunchRequest.command("agent")
        .sandboxRoot(Path.of("/tmp/workspace"))
        .logFile(new File("/tmp/work/launch.log"))
        .environment(name, "http://elsewhere.example:3128")
        .build())
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(name);
  }

  @ParameterizedTest
  @ValueSource(strings = {"NO_PROXY", "no_proxy", "No_Proxy", "nO_pRoXy"})
  void refusesTheCallersNoProxyInAnyCaseWhenTheRequestIsBuiltNamingTheVariable(String name) {
    assertThatThrownBy(() -> requestWith(Map.of(name, "own.example")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(name);
    assertThatThrownBy(() -> SandboxLaunchRequest.command("agent")
        .sandboxRoot(Path.of("/tmp/workspace"))
        .logFile(new File("/tmp/work/launch.log"))
        .environment(name, "own.example")
        .build())
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining(name);
  }

  @ParameterizedTest
  @ValueSource(strings = {"PROXY", "HTTP_PROXYLESS", "MY_PROXY_HOST", "PATH"})
  void theCanonicalConstructorKeepsNamesThatAreNoProxySetting(String name) {
    assertThat(requestWith(Map.of(name, "kept"))
        .environmentVariables())
        .containsEntry(name, "kept");
  }

  private static SandboxLaunchRequest requestWith(Map<String, String> environment) {
    return new SandboxLaunchRequest(
        List.of("agent"),
        null,
        environment,
        Set.of(),
        new File("/tmp/work/launch.log"),
        TerminalMode.NONE,
        false,
        Optional.empty(),
        List.of(),
        List.of(),
        Path.of("/tmp/workspace"),
        List.of(),
        Optional.empty(),
        Optional.empty(),
        List.of(),
        SandboxTimeouts.defaults(),
        SandboxLimits.defaults()
    );
  }
}
