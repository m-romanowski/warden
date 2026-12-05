package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;

final class ProxyClassPreload {

  static final List<String> INDEXES = List.of(
      "META-INF/warden/class-index/warden-api.txt",
      "META-INF/warden/class-index/warden-core.txt"
  );

  private static final ProxyClassPreload THIS_LOADER = new ProxyClassPreload(
      ProxyClassPreload.class.getClassLoader(), INDEXES, ProxyClassPreload::load
  );

  private final ClassLoader loader;
  private final List<String> indexes;
  private final ClassLoading loading;
  private boolean done;

  ProxyClassPreload(ClassLoader loader, List<String> indexes, ClassLoading loading) {
    this.loader = Preconditions.nonNull(loader, "loader");
    this.indexes = List.copyOf(Preconditions.nonNull(indexes, "indexes"));
    this.loading = Preconditions.nonNull(loading, "loading");
  }

  static ProxyClassPreload ofThisLoader() {
    return THIS_LOADER;
  }

  synchronized void preload() {
    if (done) {
      return;
    }
    for (String index : indexes) {
      for (String name : listed(index)) {
        try {
          loading.load(name, loader);
        } catch (ClassNotFoundException | LinkageError failure) {
          throw new SandboxEstablishmentException("the sandbox proxy cannot start: class " + name + " did not load", failure);
        }
      }
    }
    done = true;
  }

  private List<String> listed(String index) {
    URL resource = loader.getResource(index);
    if (resource == null) {
      throw new SandboxEstablishmentException("the sandbox proxy cannot start: its class index " + index + " is missing");
    }
    try (InputStream listed = resource.openStream()) {
      return new String(listed.readAllBytes(), StandardCharsets.UTF_8)
          .lines()
          .filter(name -> !name.isBlank())
          .toList();
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("the sandbox proxy cannot start: its class index " + index + " is unreadable", failure);
    }
  }

  private static void load(String name, ClassLoader loader) throws ClassNotFoundException {
    Class.forName(name, false, loader);
  }
}
