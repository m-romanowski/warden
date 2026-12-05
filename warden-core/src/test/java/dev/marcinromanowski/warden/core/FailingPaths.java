package dev.marcinromanowski.warden.core;

import java.lang.reflect.Proxy;
import java.nio.file.Path;

final class FailingPaths {

  private FailingPaths() {
  }

  static Path failingWith(Error failure) {
    return (Path) Proxy.newProxyInstance(Path.class.getClassLoader(), new Class<?>[] {Path.class},
        (proxy, method, arguments) -> switch (method.getName()) {
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == arguments[0];
          case "toString" -> "failing-path";
          default -> throw failure;
        });
  }
}
