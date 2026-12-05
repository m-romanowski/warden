package dev.marcinromanowski.warden.core;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;

final class ProxyEpisodeLaunch {

  private static final byte[] ANSWER = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] HEAD_END = {'\r', '\n', '\r', '\n'};
  private static final long SAMPLE_MILLIS = 100;
  private static final String NO_DESCRIPTOR_FREE = "errno: 24 ";

  private ProxyEpisodeLaunch() {
  }

  public static void main(String[] arguments) throws Exception {
    ProxyConnector connector = ProxyConnector.valueOf(arguments[0]);
    Path directory = Path.of(arguments[1]);
    UnixOperatingSystemMXBean os = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    int deadPort;
    try (ServerSocket dead = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      deadPort = dead.getLocalPort();
    }
    try (ServerSocket origin = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> serve(origin));
      SocketAddressResolver resolver = (host, port, context, promise) -> {
        if (host.startsWith("error")) {
          throw new AssertionError("the lookup failed");
        }
        promise.succeeded(List.of(
            new InetSocketAddress(InetAddress.getLoopbackAddress(), host.startsWith("dead") ? deadPort : origin.getLocalPort())
        ));
      };
      List<NetworkRule> rules = List.of(
          new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"),
          NetworkRule.allowHost("allowed.example", "allowed"),
          NetworkRule.allowHost("dead.example", "allowed, nothing listens"),
          NetworkRule.allowHost("error.example", "allowed, its lookup throws an Error")
      );
      NetworkAskHandler ask = asked -> asked.host()
          .equals("ask-yes.example") ? CompletableFuture.completedFuture(Decision.ALLOW) : new CompletableFuture<>();
      Path boundedDirectory = Files.createDirectories(directory.resolve("bounded"));
      try (SandboxProxyServer proxy = connector.start(directory, rules, Optional.of(ask), ProxyEpisodeLaunch::print, resolver);
          SandboxProxyServer bounded = connector.start(boundedDirectory, rules, Optional.empty(), ProxyEpisodeLaunch::print,
              ProxyAssembly.of(resolver, new Server())
                  .withProxyConnections(1))) {
        System.out.println("started " + at(connector, proxy, directory) + " " + at(connector, bounded, boundedDirectory) + " "
            + os.getOpenFileDescriptorCount());
        Thread.ofPlatform()
            .daemon()
            .start(() -> sample(os));
        BufferedReader stop = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        stop.readLine();
      }
    }
  }

  private static String at(ProxyConnector connector, SandboxProxyServer proxy, Path directory) {
    return connector == ProxyConnector.TCP ? String.valueOf(proxy.port())
        : directory.resolve(ProxyConnector.PROXY_SOCKET)
            .toString();
  }

  private static void print(String line) {
    if (line.startsWith("proxy started ")) {
      System.out.println("proxy-started " + ManagementFactory.getRuntimeMXBean()
          .getUptime());
    }
    System.out.println("LINE " + line);
  }

  private static void sample(UnixOperatingSystemMXBean os) {
    while (true) {
      System.out.println("fds " + openDescriptorsOrTheLimitWhenNoneIsFree(os));
      try {
        Thread.sleep(SAMPLE_MILLIS);
      } catch (InterruptedException stopped) {
        return;
      }
    }
  }

  private static long openDescriptorsOrTheLimitWhenNoneIsFree(UnixOperatingSystemMXBean os) {
    try {
      return os.getOpenFileDescriptorCount();
    } catch (InternalError countingNeedsaDescriptor) {
      String reason = String.valueOf(countingNeedsaDescriptor.getMessage());
      if (reason.startsWith(NO_DESCRIPTOR_FREE)) {
        return os.getMaxFileDescriptorCount();
      }
      throw countingNeedsaDescriptor;
    }
  }

  private static void serve(ServerSocket origin) {
    while (!origin.isClosed()) {
      try {
        Socket socket = origin.accept();
        Thread.ofPlatform()
            .daemon()
            .start(() -> answer(socket));
      } catch (IOException ended) {
        return;
      }
    }
  }

  private static void answer(Socket socket) {
    try (socket; InputStream input = socket.getInputStream(); OutputStream output = socket.getOutputStream()) {
      int matched = 0;
      int next;
      while ((next = input.read()) >= 0) {
        matched = next == HEAD_END[matched] ? matched + 1 : next == HEAD_END[0] ? 1 : 0;
        if (matched == HEAD_END.length) {
          output.write(ANSWER);
          output.flush();
          matched = 0;
        }
      }
    } catch (IOException ended) {
      Thread.onSpinWait();
    }
  }
}
