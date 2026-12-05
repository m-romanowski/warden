package dev.marcinromanowski.warden.core;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

final class SandboxProxyEnvironment {

  private static final List<String> PROXY_VARIABLES =
      List.of("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy");
  private static final List<String> NO_PROXY_VARIABLES = List.of("NO_PROXY", "no_proxy");
  private static final String LOOPBACK_NAMES = "localhost,127.0.0.1,::1";
  private static final String PROXY_SETTING_SUFFIX = "_proxy";
  private static final String NODE_USE_ENV_PROXY = "NODE_USE_ENV_PROXY";

  private SandboxProxyEnvironment() {
  }

  static Map<String, String> linuxChildEnvironment(
      Map<String, String> inheritedEnvironment,
      Map<String, String> callerEnvironment,
      String proxyUrl
  ) {
    Map<String, String> environment = proxiedEnvironment(inheritedEnvironment, callerEnvironment, proxyUrl);
    NO_PROXY_VARIABLES.forEach(name -> environment.put(name, LOOPBACK_NAMES));
    return Collections.unmodifiableMap(environment);
  }

  static Map<String, String> macOsChildEnvironment(
      Map<String, String> inheritedEnvironment,
      Map<String, String> callerEnvironment,
      String proxyUrl
  ) {
    return Collections.unmodifiableMap(proxiedEnvironment(inheritedEnvironment, callerEnvironment, proxyUrl));
  }

  static String proxyUrl(InetAddress address, int port) {
    String host = Preconditions.nonNull(address, "address")
        .getHostAddress();
    String authority = address instanceof Inet6Address ? "[" + host + "]" : host;
    return "http://" + authority + ":" + port;
  }

  private static Map<String, String> proxiedEnvironment(
      Map<String, String> inheritedEnvironment,
      Map<String, String> callerEnvironment,
      String proxyUrl
  ) {
    Map<String, String> environment = new LinkedHashMap<>();
    List<Map<String, String>> sources = new ArrayList<>();
    sources.add(Preconditions.nonNull(inheritedEnvironment, "inheritedEnvironment"));
    sources.add(Preconditions.nonNull(callerEnvironment, "callerEnvironment"));
    for (Map<String, String> source : sources) {
      source.forEach((name, value) -> {
        Preconditions.nonNull(name, "environment variable name");
        Preconditions.nonNull(value, "environment variable value");
        if (!isProxySetting(name)) {
          environment.put(name, value);
        }
      });
    }
    String requiredProxyUrl = Preconditions.nonBlank(proxyUrl, "proxyUrl");
    PROXY_VARIABLES.forEach(name -> environment.put(name, requiredProxyUrl));
    environment.put(NODE_USE_ENV_PROXY, "1");
    return environment;
  }

  private static boolean isProxySetting(String name) {
    return name.toLowerCase(Locale.ROOT)
        .endsWith(PROXY_SETTING_SUFFIX);
  }
}
