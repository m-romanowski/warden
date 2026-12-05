package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.util.Map;

final class PayloadEnvironment {

  private static final String HTTP_PROXY = "HTTP_PROXY";
  private static final String HTTPS_PROXY = "HTTPS_PROXY";

  private PayloadEnvironment() {
  }

  static ProcessBuilder given(ProcessBuilder processBuilder, SandboxLaunchRequest request, String proxyUrl) {
    Map<String, String> environment = processBuilder.environment();
    environment.keySet()
        .retainAll(request.inheritedEnvironmentVariables());
    environment.putAll(request.environmentVariables());
    environment.put(HTTP_PROXY, proxyUrl);
    environment.put(HTTPS_PROXY, proxyUrl);
    return processBuilder;
  }
}
