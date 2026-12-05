package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.File;
import java.lang.module.Configuration;
import java.lang.module.ModuleDescriptor;
import java.lang.module.ModuleFinder;
import java.lang.module.ModuleReference;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SandboxProxyServerModulePathTest {

  private static final int EXCHANGE_TIMEOUT_MILLIS = 10_000;

  @Test
  void answersRefusalWhenWardenRunsOnTheModulePath(@TempDir Path directory) throws Exception {
    ClassLoader loader = moduleLayerLoader(directory);
    Object denyAll = loader.loadClass(NetworkRule.class.getName())
        .getMethod("denyAll", String.class)
        .invoke(null, "nothing leaves");
    Class<?> server = loader.loadClass(SandboxProxyServer.class.getName());
    Method start = server.getDeclaredMethod(
        "startOnLoopback", InetAddress.class, List.class, Optional.class, String.class, Consumer.class
    );
    start.setAccessible(true);
    Consumer<String> diagnostics = line -> {
    };
    Object proxy = start.invoke(
        null, InetAddress.getLoopbackAddress(), List.of(denyAll), Optional.empty(), "module-path", diagnostics
    );
    Method port = server.getDeclaredMethod("port");
    port.setAccessible(true);
    String response;
    try (
        AutoCloseable closing = (AutoCloseable) proxy;
        Socket socket = new Socket(InetAddress.getLoopbackAddress(), (int) port.invoke(proxy))
    ) {
      socket.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
      socket.getOutputStream()
          .write("GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n"
              .getBytes(StandardCharsets.US_ASCII));
      response = new String(
          socket.getInputStream()
              .readAllBytes(),
          StandardCharsets.ISO_8859_1
      );
    }

    assertThat(response)
        .startsWith("HTTP/1.1 403 ");
  }

  private static ClassLoader moduleLayerLoader(Path directory) throws Exception {
    List<Path> modules = new ArrayList<>();
    modules.add(asJar(SandboxProxyServer.class, directory.resolve("warden-core.jar")));
    modules.add(asJar(NetworkRule.class, directory.resolve("warden-api.jar")));
    Arrays.stream(System.getProperty("java.class.path")
            .split(File.pathSeparator))
        .map(Path::of)
        .filter(path -> path.getFileName()
            .toString()
            .startsWith("jetty-") || path.getFileName()
            .toString()
            .startsWith("slf4j-") || path.getFileName()
            .toString()
            .startsWith("icu4j-"))
        .forEach(modules::add);
    ModuleFinder finder = ModuleFinder.of(modules.toArray(Path[]::new));
    Set<String> roots = finder.findAll()
        .stream()
        .map(ModuleReference::descriptor)
        .map(ModuleDescriptor::name)
        .collect(Collectors.toSet());
    Configuration configuration = ModuleLayer.boot()
        .configuration()
        .resolve(finder, ModuleFinder.of(), roots);
    ModuleLayer.Controller controller = ModuleLayer.defineModulesWithOneLoader(configuration, List.of(ModuleLayer.boot()),
        ClassLoader.getPlatformClassLoader());
    controller.enableNativeAccess(controller.layer()
        .findModule("warden.core")
        .orElseThrow());
    return controller.layer()
        .findLoader("warden.core");
  }

  private static Path asJar(Class<?> type, Path jar) throws Exception {
    Path location = Path.of(type.getProtectionDomain()
        .getCodeSource()
        .getLocation()
        .toURI());
    if (Files.isRegularFile(location)) {
      Files.copy(location, jar);
      return jar;
    }
    try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
      for (Path root : everyOutputOfTheModule(location)) {
        addEveryFile(out, root);
      }
    }
    return jar;
  }

  private static List<Path> everyOutputOfTheModule(Path classes) {
    Path build = classes.getParent()
        .getParent()
        .getParent();
    return Stream.of(classes, build.resolve("resources/main"), build.resolve("generated/class-index"))
        .filter(Files::isDirectory)
        .toList();
  }

  private static void addEveryFile(JarOutputStream out, Path root) throws Exception {
    try (Stream<Path> files = Files.walk(root)) {
      for (Path file : files.filter(Files::isRegularFile)
          .toList()) {
        out.putNextEntry(new JarEntry(root.relativize(file)
            .toString()
            .replace(File.separatorChar, '/')));
        out.write(Files.readAllBytes(file));
        out.closeEntry();
      }
    }
  }
}
