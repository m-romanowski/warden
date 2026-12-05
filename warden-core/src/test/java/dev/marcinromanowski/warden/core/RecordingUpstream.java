package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;

final class RecordingUpstream implements AutoCloseable {

  private static final long ANSWER_GATE_SECONDS = 5;

  private final Server server;
  private final ServerConnector connector;
  private final List<HttpFields> headers = new CopyOnWriteArrayList<>();
  private final List<String> bodies = new CopyOnWriteArrayList<>();
  private final List<String> requestLines = new CopyOnWriteArrayList<>();

  private RecordingUpstream() {
    this(Optional.empty());
  }

  private RecordingUpstream(Optional<Semaphore> answerOnce) {
    server = new Server();
    HttpConfiguration configuration = new HttpConfiguration();
    configuration.setSendServerVersion(false);
    configuration.setSendDateHeader(false);
    connector = new ServerConnector(server, new HttpConnectionFactory(configuration));
    connector.setHost(
        InetAddress.getLoopbackAddress()
            .getHostAddress()
    );
    server.addConnector(connector);
    server.setHandler(new Handler.Abstract() {
      @Override
      public boolean handle(Request request, Response response, Callback callback) throws Exception {
        headers.add(request.getHeaders()
            .asImmutable());
        requestLines.add(request.getMethod() + " " + request.getHttpURI()
            .getPathQuery() + " " + request.getConnectionMetaData()
            .getHttpVersion()
            .asString());
        bodies.add(Content.Source.asString(request, StandardCharsets.UTF_8));
        if (answerOnce.isPresent()) {
          answerOnce.get()
              .tryAcquire(ANSWER_GATE_SECONDS, TimeUnit.SECONDS);
        }
        response.setStatus(HttpStatus.OK_200);
        callback.succeeded();
        return true;
      }
    });
  }

  static RecordingUpstream start() throws Exception {
    return started(new RecordingUpstream());
  }

  static RecordingUpstream startAnsweringOnce(Semaphore gate) throws Exception {
    return started(new RecordingUpstream(Optional.of(gate)));
  }

  private static RecordingUpstream started(RecordingUpstream upstream) throws Exception {
    upstream.server.start();
    return upstream;
  }

  int port() {
    return connector.getLocalPort();
  }

  List<HttpFields> headers() {
    return List.copyOf(headers);
  }

  List<String> bodies() {
    return List.copyOf(bodies);
  }

  List<String> requestLines() {
    return List.copyOf(requestLines);
  }

  @Override
  public void close() throws Exception {
    server.stop();
  }
}
