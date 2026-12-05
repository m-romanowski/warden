package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

class ProxyClassPreloadTest {

  private static final String DENIED = "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n";
  private static final String FAILING_ONCE = Utf8HostEndPoint.class.getName();
  private static final List<NetworkRule> RULES = List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"));
  private static final SocketAddressResolver NOWHERE = (host, port, context, promise) -> promise.succeeded(
      List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), 9))
  );

  static Stream<Arguments> everyIndexOnEveryConnector() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> ProxyClassPreload.INDEXES.stream()
            .flatMap(index -> Stream.of(Arguments.of(connector, index, true), Arguments.of(connector, index, false))));
  }

  @ParameterizedTest
  @MethodSource("everyIndexOnEveryConnector")
  void refusesToStartTheProxyWhenItsClassIndexIsMissingOrUnreadable(
      ProxyConnector connector,
      String index,
      boolean missing,
      @TempDir Path socketDirectory
  ) {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    Server server = new Server();
    ProxyClassPreload preload = new ProxyClassPreload(
        new IndexHidingLoader(index, missing), ProxyClassPreload.INDEXES, (name, loader) -> Thread.onSpinWait()
    );

    assertThatThrownBy(() -> connector.start(socketDirectory, RULES, Optional.empty(), diagnostics::add, NOWHERE, server, preload))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(index);
    assertThat(server.getConnectors())
        .isEmpty();
    assertThat(server.isStarted())
        .isFalse();
    assertThat(Files.exists(socketDirectory.resolve(ProxyConnector.PROXY_SOCKET)))
        .isFalse();
    assertThat(diagnostics)
        .isEmpty();
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void retriesTheFailedPreloadAndServesOnceEveryClassLoaded(ProxyConnector connector, @TempDir Path socketDirectory)
      throws IOException {
    List<String> loaded = new CopyOnWriteArrayList<>();
    AtomicBoolean failed = new AtomicBoolean();
    ProxyClassPreload preload = new ProxyClassPreload(
        ProxyClassPreload.class.getClassLoader(), ProxyClassPreload.INDEXES, (name, loader) -> {
          if (name.equals(FAILING_ONCE) && failed.compareAndSet(false, true)) {
            throw new NoClassDefFoundError(name);
          }
          loaded.add(name);
        }
    );

    assertThatThrownBy(() -> connector.start(socketDirectory, RULES, Optional.empty(), line -> Thread.onSpinWait(), NOWHERE, new Server(),
        preload))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(FAILING_ONCE);
    loaded.clear();
    try (SandboxProxyServer proxy = connector.start(socketDirectory, RULES, Optional.empty(), line -> Thread.onSpinWait(), NOWHERE,
        new Server(), preload)) {
      assertThat(loaded)
          .containsExactlyElementsOf(everyListedClass());
      assertThat(connector.exchange(proxy, socketDirectory, DENIED))
          .startsWith("HTTP/1.1 403 ");
    }
  }

  private static List<String> everyListedClass() throws IOException {
    List<String> names = new ArrayList<>();
    for (String index : ProxyClassPreload.INDEXES) {
      try (InputStream listed = ProxyClassPreload.class.getClassLoader()
          .getResourceAsStream(index)) {
        assertThat(listed)
            .isNotNull();
        new String(listed.readAllBytes(), StandardCharsets.UTF_8)
            .lines()
            .filter(name -> !name.isBlank())
            .forEach(names::add);
      }
    }
    return names;
  }
}
