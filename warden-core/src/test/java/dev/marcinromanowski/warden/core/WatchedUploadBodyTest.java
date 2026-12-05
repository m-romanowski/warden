package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.lang.reflect.Field;
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class WatchedUploadBodyTest {

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "a plain upload | '' | ProxyRequestContent",
      "an upload that expects 100 | 100-continue | AsyncRequestContent"
  })
  void watchesTheBodyTheProxyHandsItsClient(String name, String expect, String body, @TempDir Path directory)
      throws Exception {
    CompletableFuture<String> watched = new CompletableFuture<>();
    Server proxyServer = new Server();
    try (
        SandboxProxyServer proxy = ProxyConnector.TCP.start(
            directory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), line -> {
            }, (host, port, context, promise) -> promise.failed(new UnknownHostException(host)), proxyServer
        );
        ProxyConversation conversation = ProxyConnector.TCP.open(proxy, directory)
    ) {
      for (HttpClient client : proxyServer.getContainedBeans(HttpClient.class)) {
        client.getRequestListeners()
            .addQueuedListener(request -> watched.complete(watchedBody(request.getBody())));
      }
      conversation.send("POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\n"
          + (expect.isEmpty() ? "" : "Expect: " + expect + "\r\n") + "Content-Length: 5\r\n\r\nabcde");
      watched.get(10, TimeUnit.SECONDS);
    }

    assertThat(watched.get())
        .isEqualTo("UntypedRequestContent over " + body);
  }

  private static String watchedBody(Object upload) {
    try {
      Field inner = upload.getClass()
          .getDeclaredField("body");
      inner.setAccessible(true);
      return upload.getClass()
          .getSimpleName() + " over " + inner.get(upload)
          .getClass()
          .getSimpleName();
    } catch (ReflectiveOperationException unreadable) {
      return "unreadable " + unreadable;
    }
  }
}
