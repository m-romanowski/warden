package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.SocketChannel;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.MAC)
class SandboxProxyServerHoldsTest {

  private static final InetAddress PRIMARY = InetAddress.ofLiteral("127.0.0.1");

  @Test
  void keepsItsPortAfterItStopsServingUntilItsHoldsClose() {
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(PRIMARY, List.of(NetworkRule.allowHost("*", "every host")),
        Optional.empty(), "stop", NoOp::ignore, NowhereResolver.resolver(), SandboxProxyServer.newServer());
    int port = proxy.port();

    proxy.stopServing();
    boolean takenAfterTheStop = !binds(port);
    proxy.closeHolds();
    boolean takenAfterTheHolds = !binds(port);
    proxy.close();

    assertThat(takenAfterTheStop)
        .isTrue();
    assertThat(takenAfterTheHolds)
        .isFalse();
  }

  private static boolean binds(int port) {
    try (SocketChannel channel = SocketChannel.open()) {
      channel.setOption(StandardSocketOptions.SO_REUSEADDR, true);
      channel.bind(new InetSocketAddress(PRIMARY, port));
      return true;
    } catch (IOException taken) {
      return false;
    }
  }
}
