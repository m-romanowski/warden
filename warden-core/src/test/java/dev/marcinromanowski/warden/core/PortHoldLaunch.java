package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.List;
import java.util.Optional;

final class PortHoldLaunch {

  private static final String IPV4_STACK_ONLY = "java.net.preferIPv4Stack";

  private PortHoldLaunch() {
  }

  public static void main(String[] arguments) throws IOException {
    new ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        .close();
    if (arguments.length > 0 && arguments[0].equals("clear")) {
      System.clearProperty(IPV4_STACK_ONLY);
    } else if (arguments.length > 0) {
      System.setProperty(IPV4_STACK_ONLY, arguments[0]);
    }
    try (
        SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(
            InetAddress.getLoopbackAddress(), List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "port-hold", line -> {
            }
        )
    ) {
      System.out.println("held " + proxy.port());
      System.out.flush();
      System.in.read();
    } catch (SandboxEstablishmentException refused) {
      System.out.println("refused " + refused.getMessage());
    }
  }
}
