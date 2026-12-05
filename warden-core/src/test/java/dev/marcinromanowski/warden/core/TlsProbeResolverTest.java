package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import org.eclipse.jetty.util.Promise;
import org.junit.jupiter.api.Test;

class TlsProbeResolverTest {

  private static final int PORT = 4711;

  @Test
  void resolvesTheProbeNameAtItsPortToIpv6Loopback() throws Exception {
    assertThat(resolved(TlsProbeResolver.NAME, PORT)
        .get())
        .containsExactly(new InetSocketAddress(InetAddress.getByName("::1"), PORT));
  }

  @Test
  void refusesAnotherNameAndAnotherPort() {
    for (CompletableFuture<List<InetSocketAddress>> refused : List.of(resolved("localhost", PORT), resolved(TlsProbeResolver.NAME,
        PORT + 1))) {
      assertThat(refused)
          .failsWithin(Duration.ZERO)
          .withThrowableOfType(ExecutionException.class)
          .withCauseInstanceOf(UnknownHostException.class);
    }
  }

  private static CompletableFuture<List<InetSocketAddress>> resolved(String host, int port) {
    CompletableFuture<List<InetSocketAddress>> result = new CompletableFuture<>();
    TlsProbeResolver resolver = new TlsProbeResolver(PORT);
    resolver.resolve(host, port, Map.of(), new Promise<>() {
      @Override
      public void succeeded(List<InetSocketAddress> addresses) {
        result.complete(addresses);
      }

      @Override
      public void failed(Throwable failure) {
        result.completeExceptionally(failure);
      }
    });
    return result;
  }
}
