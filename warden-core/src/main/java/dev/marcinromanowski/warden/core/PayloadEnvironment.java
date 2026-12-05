package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.util.Map;

final class PayloadEnvironment {

  static final ProxyVariables LINUX = SandboxProxyEnvironment::linuxChildEnvironment;
  static final ProxyVariables MACOS = SandboxProxyEnvironment::macOsChildEnvironment;

  private PayloadEnvironment() {
  }

  static ProcessBuilder given(ProcessBuilder processBuilder, SandboxLaunchRequest request, ProxyVariables proxyVariables,
      String proxyUrl) {
    Map<String, String> environment = processBuilder.environment();
    environment.keySet()
        .retainAll(request.inheritedEnvironmentVariables());
    Map<String, String> given = proxyVariables.childEnvironment(environment, request.environmentVariables(), proxyUrl);
    environment.keySet()
        .retainAll(given.keySet());
    given.forEach((name, value) -> {
      if (!value.equals(environment.get(name))) {
        environment.put(name, value);
      }
    });
    return processBuilder;
  }
}
