package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.entry;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxProxyEnvironmentTest {

  private static final String PROXY_URL = "http://127.0.0.1:18080";
  private static final String LOOPBACK_NAMES = "localhost,127.0.0.1,::1";

  @Test
  void pointsEveryProxyVariableAtTheProxyAndKeepsLoopbackOffItOnLinux() {
    Map<String, String> environment = SandboxProxyEnvironment.linuxChildEnvironment(Map.of(), Map.of(), PROXY_URL);

    assertThat(environment)
        .containsOnly(
            entry("HTTP_PROXY", PROXY_URL),
            entry("HTTPS_PROXY", PROXY_URL),
            entry("http_proxy", PROXY_URL),
            entry("https_proxy", PROXY_URL),
            entry("ALL_PROXY", PROXY_URL),
            entry("all_proxy", PROXY_URL),
            entry("NO_PROXY", LOOPBACK_NAMES),
            entry("no_proxy", LOOPBACK_NAMES),
            entry("NODE_USE_ENV_PROXY", "1")
        );
  }

  @Test
  void pointsEveryProxyVariableAtTheProxyAndSetsNoNoProxyNameOnMacOs() {
    Map<String, String> environment = SandboxProxyEnvironment.macOsChildEnvironment(Map.of(), Map.of(), PROXY_URL);

    assertThat(environment)
        .containsOnly(
            entry("HTTP_PROXY", PROXY_URL),
            entry("HTTPS_PROXY", PROXY_URL),
            entry("http_proxy", PROXY_URL),
            entry("https_proxy", PROXY_URL),
            entry("ALL_PROXY", PROXY_URL),
            entry("all_proxy", PROXY_URL),
            entry("NODE_USE_ENV_PROXY", "1")
        );
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "ftp_proxy", "Ftp_Proxy", "NO_PROXY", "No_Proxy",
      "nO_pRoXy", "NODE_USE_ENV_PROXY", "SOCKS_PROXY", "npm_config_proxy", "npm_config_https_proxy", "PIP_PROXY"
  })
  void dropsEveryInheritedProxySettingInAnyCase(String name) {
    Map<String, String> inherited = Map.of("PATH", "/usr/bin:/bin", name, "socks5h://elsewhere.example:1080");

    assertThat(SandboxProxyEnvironment.linuxChildEnvironment(inherited, Map.of(), PROXY_URL))
        .containsEntry("PATH", "/usr/bin:/bin")
        .doesNotContainValue("socks5h://elsewhere.example:1080");
    assertThat(SandboxProxyEnvironment.macOsChildEnvironment(inherited, Map.of(), PROXY_URL))
        .containsEntry("PATH", "/usr/bin:/bin")
        .doesNotContainValue("socks5h://elsewhere.example:1080");
  }

  @Test
  void givesTheChildExactlyWardensNoProxyWhateverItInheritsOrTheCallerPassesOnLinux() {
    Map<String, String> environment = SandboxProxyEnvironment.linuxChildEnvironment(
        Map.of("NO_PROXY", "inherited.example", "no_proxy", "*"), Map.of("No_Proxy", "caller.example"), PROXY_URL
    );

    assertThat(environment.entrySet())
        .filteredOn(variable -> variable.getKey()
            .equalsIgnoreCase("no_proxy"))
        .containsExactlyInAnyOrder(entry("NO_PROXY", LOOPBACK_NAMES), entry("no_proxy", LOOPBACK_NAMES));
  }

  @Test
  void givesTheChildNoNoProxyWhateverItInheritsOrTheCallerPassesOnMacOs() {
    Map<String, String> environment = SandboxProxyEnvironment.macOsChildEnvironment(
        Map.of("NO_PROXY", "inherited.example", "no_proxy", "*"), Map.of("No_Proxy", "caller.example"), PROXY_URL
    );

    assertThat(environment.keySet())
        .noneMatch(name -> name.equalsIgnoreCase("no_proxy"));
  }

  @Test
  void letsTheCallersOwnVariableWinOverAnInheritedOne() {
    Map<String, String> environment = SandboxProxyEnvironment.linuxChildEnvironment(
        Map.of("SHARED", "inherited"),
        Map.of("SHARED", "caller"),
        PROXY_URL
    );

    assertThat(environment)
        .containsEntry("SHARED", "caller");
  }

  @Test
  void bracketsAnIpv6LoopbackInTheProxyUrl() throws UnknownHostException {
    assertThat(SandboxProxyEnvironment.proxyUrl(InetAddress.getByName("::1"), 50332))
        .isEqualTo("http://[0:0:0:0:0:0:0:1]:50332");
  }

  @Test
  void leavesAnIpv4LoopbackUnbracketedInTheProxyUrl() throws UnknownHostException {
    assertThat(SandboxProxyEnvironment.proxyUrl(InetAddress.getByName("127.0.0.1"), 50332))
        .isEqualTo("http://127.0.0.1:50332");
  }

  @ParameterizedTest
  @MethodSource("nullEntries")
  void refusesAnInheritedVariableWithNoNameOrNoValue(String platform, Map<String, String> entry, String refusal) {
    assertThatThrownBy(() -> childEnvironment(platform, entry, Map.of()))
        .isInstanceOf(NullPointerException.class)
        .hasMessage(refusal);
  }

  @ParameterizedTest
  @MethodSource("nullEntries")
  void refusesVariableTheCallerPassesWithNoNameOrNoValue(String platform, Map<String, String> entry, String refusal) {
    assertThatThrownBy(() -> childEnvironment(platform, Map.of(), entry))
        .isInstanceOf(NullPointerException.class)
        .hasMessage(refusal);
  }

  @ParameterizedTest
  @ValueSource(strings = {"linux", "macOS"})
  void givesChildEnvironmentNoCallerCanChange(String platform) {
    Map<String, String> environment = childEnvironment(platform, Map.of("PATH", "/usr/bin:/bin"), Map.of("CALLER", "x"));

    assertThatThrownBy(() -> environment.put("CALLER", "changed"))
        .isInstanceOf(UnsupportedOperationException.class);
  }

  private static Stream<Arguments> nullEntries() {
    return Stream.of("linux", "macOS")
        .flatMap(platform -> Stream.of(
            Arguments.of(platform, entryOf(null, "x"), "environment variable name must not be null"),
            Arguments.of(platform, entryOf("NAME", null), "environment variable value must not be null")
        ));
  }

  private static Map<String, String> childEnvironment(String platform, Map<String, String> inherited, Map<String, String> caller) {
    if (platform.equals("linux")) {
      return SandboxProxyEnvironment.linuxChildEnvironment(inherited, caller, PROXY_URL);
    }
    return SandboxProxyEnvironment.macOsChildEnvironment(inherited, caller, PROXY_URL);
  }

  private static Map<String, String> entryOf(String name, String value) {
    Map<String, String> entry = new HashMap<>();
    entry.put(name, value);
    return entry;
  }
}
