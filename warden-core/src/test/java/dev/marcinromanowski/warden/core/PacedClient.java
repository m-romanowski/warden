package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.Server;

final class PacedClient {

  static final String HALF_CLOSE = "<half close>";

  private static final Pattern STATUS = Pattern.compile("HTTP/1\\.[01] (\\d{3})");
  private static final int PAUSE_MILLIS = 300;
  private static final int QUIET_MILLIS = 500;
  private static final int LAST_ANSWER_MILLIS = 3000;
  private static final int READ_BYTES = 16_384;
  private static final int KEPT_HEADS = 64;

  private PacedClient() {
  }

  static PacedOutcome exchange(List<NetworkRule> rules, List<String> writes) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    ByteArrayOutputStream received = new ByteArrayOutputStream();
    Semaphore reportedSent = new Semaphore(0);
    List<Utf8HostEndPoint> rawLayers = new ArrayList<>();
    Server proxyServer = new Server();
    try (AnsweringOrigin origin = AnsweringOrigin.start(reportedSent)) {
      try (
          SandboxProxyServer proxy = ProxyConnector.TCP.start(
              null, rules, Optional.empty(), diagnostics::add, origin.resolver(), proxyServer
          );
          Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.port())
      ) {
        proxyServer.getContainedBeans(HttpClient.class)
            .forEach(httpClient -> httpClient.getRequestListeners()
                .addSuccessListener(request -> {
                  if (request.getBody() != null && request.getBody()
                      .getLength() != 0) {
                    reportedSent.release();
                  }
                }));
        OutputStream out = client.getOutputStream();
        InputStream in = client.getInputStream();
        for (String write : writes) {
          if (write.equals(HALF_CLOSE)) {
            client.shutdownOutput();
          } else {
            out.write(write.getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
          }
          Thread.sleep(PAUSE_MILLIS);
          rawLayersOf(proxyServer, rawLayers);
          drain(client, in, received, QUIET_MILLIS);
        }
        drain(client, in, received, LAST_ANSWER_MILLIS);
      }
    }
    List<String> statuses = new ArrayList<>();
    Matcher status = STATUS.matcher(received.toString(StandardCharsets.ISO_8859_1));
    while (status.find()) {
      statuses.add(status.group(1));
    }
    return new PacedOutcome(statuses, diagnostics.stream()
        .filter(line -> !line.startsWith("proxy "))
        .toList(), keptHeads(rawLayers));
  }

  private static void rawLayersOf(Server proxyServer, List<Utf8HostEndPoint> rawLayers) {
    for (Connector connector : proxyServer.getConnectors()) {
      for (EndPoint endPoint : connector.getConnectedEndPoints()) {
        Connection connection = endPoint.getConnection();
        if (connection != null && connection.getEndPoint() instanceof Utf8HostEndPoint rawLayer && !rawLayers.contains(rawLayer)) {
          rawLayers.add(rawLayer);
        }
      }
    }
  }

  private static List<String> keptHeads(List<Utf8HostEndPoint> rawLayers) {
    List<String> kept = new ArrayList<>();
    for (Utf8HostEndPoint rawLayer : rawLayers) {
      for (long number = 1; number <= KEPT_HEADS; number++) {
        rawLayer.writes()
            .head(number)
            .ifPresent(head -> kept.add(head.ordinal() + " " + head.subject() + head.unreadable()
                .map(reason -> " unreadable " + reason)
                .orElse("")));
      }
    }
    return kept;
  }

  private static void drain(Socket client, InputStream in, ByteArrayOutputStream received, int quietMillis) throws IOException {
    client.setSoTimeout(quietMillis);
    byte[] buffer = new byte[READ_BYTES];
    try {
      int read = in.read(buffer);
      while (read >= 0) {
        received.write(buffer, 0, read);
        read = in.read(buffer);
      }
    } catch (SocketTimeoutException quiet) {
      return;
    } catch (IOException reset) {
      return;
    }
  }
}
