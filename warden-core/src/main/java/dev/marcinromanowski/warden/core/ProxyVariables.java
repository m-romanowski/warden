package dev.marcinromanowski.warden.core;

import java.util.Map;

@FunctionalInterface
interface ProxyVariables {

  Map<String, String> childEnvironment(Map<String, String> inherited, Map<String, String> caller, String proxyUrl);
}
