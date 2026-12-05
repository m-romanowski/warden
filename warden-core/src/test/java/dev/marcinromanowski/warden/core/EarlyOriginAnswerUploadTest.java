package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EarlyOriginAnswerUploadTest {

  private static final int PART_BYTES = 64 * 1024;
  private static final int PARTS = 3;
  private static final long PAUSE_MILLIS = 1_500;
  private static final long ORIGIN_WAIT_MILLIS = 10_000;

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void keepsWhatTheOriginReceivesOfAnUploadItAnsweredWithCloseBeforeItsBodyEnded(ProxyConnector connector,
      @TempDir Path socketDirectory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    String head;
    long received;
    try (
        EarlyAnsweringOrigin origin = EarlyAnsweringOrigin.start(PART_BYTES / 2);
        SandboxProxyServer proxy = connector.start(socketDirectory, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(),
            lines::add, origin.resolver());
        ProxyConversation client = connector.open(proxy, socketDirectory)
    ) {
      client.send("POST http://allowed.example/upload HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: " + PARTS * PART_BYTES
          + "\r\n\r\n");
      client.send(new byte[PART_BYTES]);
      head = client.readHead();
      for (int part = 1; part < PARTS; part++) {
        Thread.sleep(PAUSE_MILLIS);
        sendQuietly(client);
      }
      received = origin.bodyBytesWhenItEnded(ORIGIN_WAIT_MILLIS);
    }
    List<String> upload = lines.stream()
        .filter(line -> line.startsWith("HTTP POST "))
        .toList();
    System.out.println("[early origin answer] " + connector + " head=" + head.lines()
        .findFirst()
        .orElse("") + " origin received=" + received + " lines=" + upload);

    assertThat(head)
        .startsWith("HTTP/1.1 200 ");
    assertThat(received)
        .isEqualTo((long) PARTS * PART_BYTES);
    assertThat(upload)
        .containsExactly("HTTP POST http://allowed.example/upload decision=ALLOW");
  }

  private static void sendQuietly(ProxyConversation client) {
    try {
      client.send(new byte[PART_BYTES]);
    } catch (IOException refused) {
      System.out.println("[early origin answer] client write failed: " + refused);
    }
  }
}
