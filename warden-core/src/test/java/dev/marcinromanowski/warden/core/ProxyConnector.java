package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;

enum ProxyConnector {
  TCP {
    @Override
    SandboxProxyServer startAsTheLauncherDoes(Path socketDirectory, List<NetworkRule> rules, Consumer<String> diagnostics) {
      return SandboxProxyServer.startOnLoopback(
          InetAddress.getLoopbackAddress(), rules, Optional.empty(), "proxy-test", diagnostics
      );
    }

    @Override
    SandboxProxyServer startOnItsOwnServer(
        Path socketDirectory,
        List<NetworkRule> rules,
        Consumer<String> diagnostics,
        SocketAddressResolver upstreamResolver
    ) {
      return SandboxProxyServer.startOnLoopback(
          InetAddress.getLoopbackAddress(), rules, Optional.empty(), "proxy-test", diagnostics, ReportedResolver.of(upstreamResolver)
      );
    }

    @Override
    SandboxProxyServer start(
        Path socketDirectory,
        List<NetworkRule> rules,
        Optional<NetworkAskHandler> askHandler,
        Consumer<String> diagnostics,
        ProxyAssembly assembly
    ) {
      return SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), rules, askHandler, "proxy-test", diagnostics, assembly);
    }

    @Override
    ProxyConversation open(SandboxProxyServer proxy, Path socketDirectory) throws IOException {
      Socket socket = new Socket(InetAddress.getLoopbackAddress(), proxy.port());
      socket.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
      return new ProxyConversation(socket.getInputStream(), socket.getOutputStream(), socket);
    }

    @Override
    ProxyConversation openResettingOnClose(SandboxProxyServer proxy, Path socketDirectory) throws IOException {
      Socket socket = new Socket(InetAddress.getLoopbackAddress(), proxy.port());
      socket.setSoTimeout(EXCHANGE_TIMEOUT_MILLIS);
      socket.setSoLinger(true, 0);
      return new ProxyConversation(socket.getInputStream(), socket.getOutputStream(), socket);
    }
  },
  UNIX_DOMAIN {
    @Override
    SandboxProxyServer startAsTheLauncherDoes(Path socketDirectory, List<NetworkRule> rules, Consumer<String> diagnostics) {
      return SandboxProxyServer.startOnUnixSocket(
          socketDirectory.resolve(PROXY_SOCKET), rules, Optional.empty(), "proxy-test", diagnostics
      );
    }

    @Override
    SandboxProxyServer startOnItsOwnServer(
        Path socketDirectory,
        List<NetworkRule> rules,
        Consumer<String> diagnostics,
        SocketAddressResolver upstreamResolver
    ) {
      return SandboxProxyServer.startOnUnixSocket(
          socketDirectory.resolve(PROXY_SOCKET), rules, Optional.empty(), "proxy-test", diagnostics, ReportedResolver.of(upstreamResolver)
      );
    }

    @Override
    SandboxProxyServer start(
        Path socketDirectory,
        List<NetworkRule> rules,
        Optional<NetworkAskHandler> askHandler,
        Consumer<String> diagnostics,
        ProxyAssembly assembly
    ) {
      return SandboxProxyServer.startOnUnixSocket(
          socketDirectory.resolve(PROXY_SOCKET), rules, askHandler, "proxy-test", diagnostics, assembly
      );
    }

    @Override
    ProxyConversation open(SandboxProxyServer proxy, Path socketDirectory) throws IOException {
      SelectingUnixSocket socket = SelectingUnixSocket.connect(
          socketDirectory.resolve(PROXY_SOCKET), Duration.ofMillis(EXCHANGE_TIMEOUT_MILLIS)
      );
      return new ProxyConversation(socket.input(), socket.output(), socket);
    }
  };

  static final String PROXY_SOCKET = "proxy.sock";
  private static final int EXCHANGE_TIMEOUT_MILLIS = 10_000;

  abstract SandboxProxyServer startOnItsOwnServer(
      Path socketDirectory,
      List<NetworkRule> rules,
      Consumer<String> diagnostics,
      SocketAddressResolver upstreamResolver
  );

  abstract SandboxProxyServer startAsTheLauncherDoes(
      Path socketDirectory,
      List<NetworkRule> rules,
      Consumer<String> diagnostics
  );

  SandboxProxyServer start(
      Path socketDirectory,
      List<NetworkRule> rules,
      Optional<NetworkAskHandler> askHandler,
      Consumer<String> diagnostics,
      SocketAddressResolver upstreamResolver
  ) {
    return start(socketDirectory, rules, askHandler, diagnostics, upstreamResolver, new Server());
  }

  SandboxProxyServer start(
      Path socketDirectory,
      List<NetworkRule> rules,
      Optional<NetworkAskHandler> askHandler,
      Consumer<String> diagnostics,
      SocketAddressResolver upstreamResolver,
      Server server
  ) {
    return start(socketDirectory, rules, askHandler, diagnostics, upstreamResolver, server, ProxyClassPreload.ofThisLoader());
  }

  SandboxProxyServer start(
      Path socketDirectory,
      List<NetworkRule> rules,
      Optional<NetworkAskHandler> askHandler,
      Consumer<String> diagnostics,
      SocketAddressResolver upstreamResolver,
      Server server,
      ProxyClassPreload preload
  ) {
    return start(socketDirectory, rules, askHandler, diagnostics, ProxyAssembly.of(ReportedResolver.of(upstreamResolver), server)
        .withPreload(preload));
  }

  abstract SandboxProxyServer start(
      Path socketDirectory,
      List<NetworkRule> rules,
      Optional<NetworkAskHandler> askHandler,
      Consumer<String> diagnostics,
      ProxyAssembly assembly
  );

  abstract ProxyConversation open(SandboxProxyServer proxy, Path socketDirectory) throws IOException;

  ProxyConversation openResettingOnClose(SandboxProxyServer proxy, Path socketDirectory) throws IOException {
    return open(proxy, socketDirectory);
  }

  String exchange(SandboxProxyServer proxy, Path socketDirectory, String rawRequest) throws IOException {
    return exchange(proxy, socketDirectory, rawRequest.getBytes(StandardCharsets.US_ASCII));
  }

  String exchange(SandboxProxyServer proxy, Path socketDirectory, byte[] rawRequest) throws IOException {
    try (ProxyConversation conversation = open(proxy, socketDirectory)) {
      conversation.send(rawRequest);
      return conversation.readToEnd();
    }
  }
}
