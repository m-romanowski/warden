package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.SocketChannel;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.handler.ConnectHandler;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.HostPort;
import org.eclipse.jetty.util.Promise;

final class SandboxConnectHandler extends ConnectHandler {

  private final NetworkDecisions decisions;
  private final ExchangeLines lines;
  private final AddressRuleResolver upstreamResolver;
  private final ProxyOwnAddress ownAddress;
  private final Consumer<String> connectSeam;
  private final ThreadLocal<CanonicalHost> decidedTarget = new ThreadLocal<>();
  private final Map<Request, ConnectingTunnel> connecting = new ConcurrentHashMap<>();

  SandboxConnectHandler(
      Handler handler,
      NetworkDecisions decisions,
      ExchangeLines lines,
      AddressRuleResolver upstreamResolver,
      ProxyOwnAddress ownAddress,
      Consumer<String> connectSeam
  ) {
    super(handler);
    this.connectSeam = Preconditions.nonNull(connectSeam, "connectSeam");
    this.decisions = Preconditions.nonNull(decisions, "decisions");
    this.lines = Preconditions.nonNull(lines, "lines");
    this.upstreamResolver = Preconditions.nonNull(upstreamResolver, "upstreamResolver");
    this.ownAddress = Preconditions.nonNull(ownAddress, "ownAddress");
  }

  @Override
  protected void handleConnect(Request request, Response response, Callback callback, String serverAddress) {
    ClientExchange exchange = lines.of(request);
    String sent = exchange.sentTarget()
        .map(SentTarget::target)
        .orElseThrow();
    HostPort hostPort;
    CanonicalHost host;
    try {
      hostPort = new HostPort(serverAddress);
      host = CanonicalHost.of(hostPort.getHost());
    } catch (IllegalArgumentException unreadable) {
      refuseUnforwardable(request, response, callback, "the target names no host it can read");
      return;
    }
    if (!hostPort.hasPort()) {
      boolean unbracketed = serverAddress.startsWith("[") && !sent.startsWith("[");
      refuseUnforwardable(
          request, response, callback, unbracketed ? "the target names an IPv6 address without brackets" : "the target names no port"
      );
      return;
    }
    String hostField = request.getHeaders()
        .get(HttpHeader.HOST);
    if (!SentPort.readable(sent) || hostField != null && !SentPort.readable(hostField)) {
      exchange.refused(exchange.subject(), HttpStatus.BAD_REQUEST_400 + " " + RefusalReason.BAD_PORT);
      Response.writeError(request, response, callback, HttpStatus.BAD_REQUEST_400);
      return;
    }
    if (host.inInvalidDomain()) {
      exchange.refused(exchange.subject(), HttpStatus.FORBIDDEN_403 + " " + RefusalReason.RESERVED_TUNNEL);
      SandboxRefusal.write(request, response, callback);
      return;
    }
    if (ownAddress.refusedAsTarget(request, response, callback, host, hostPort.getPort())) {
      return;
    }
    CompletableFuture<Decision> pendingDecision = decisions.decide(host, hostPort.getPort());
    pendingDecision.whenCompleteAsync(
        (decision, throwable) -> {
          try {
            completeConnect(request, response, callback, serverAddress, host, throwable != null ? Decision.DENY : decision);
          } catch (Throwable failure) {
            failConnect(request, callback, failure);
          }
        },
        getExecutor()
    );
  }

  private void failConnect(Request request, Callback callback, Throwable failure) {
    connecting.remove(request);
    callback.failed(failure);
    if (failure instanceof VirtualMachineError fatal) {
      throw fatal;
    }
  }

  private void refuseUnforwardable(Request request, Response response, Callback callback, String reason) {
    ClientExchange exchange = lines.of(request);
    exchange.refused(exchange.subject(), "unforwardable " + reason);
    Response.writeError(request, response, callback, HttpStatus.BAD_REQUEST_400);
  }

  private void completeConnect(
      Request request,
      Response response,
      Callback callback,
      String serverAddress,
      CanonicalHost host,
      Decision decision
  ) {
    String subject = lines.of(request)
        .subject();
    if (decisions.closed()) {
      endUnanswered(request, subject, callback);
      return;
    }
    if (decision != Decision.ALLOW) {
      lines.of(request)
          .denied(subject);
      SandboxRefusal.write(request, response, callback);
      return;
    }
    lines.decided(subject + " decision=" + decision);
    connecting.put(request, new ConnectingTunnel(subject, response, callback));
    connectSeam.accept(subject);
    decidedTarget.set(host);
    try {
      super.handleConnect(request, response, callback, serverAddress);
    } finally {
      decidedTarget.remove();
    }
  }

  @Override
  public boolean validateDestination(String host, int port) {
    return decidedTarget.get() != null;
  }

  @Override
  protected void connectToServer(Request request, String host, int port, Promise<SocketChannel> promise) {
    String target = decidedTarget.get()
        .text();
    upstreamResolver.resolve(target, port, Map.of(), new Promise<>() {
      @Override
      public void succeeded(List<InetSocketAddress> addresses) {
        connect(addresses.getFirst(), promise);
      }

      @Override
      public void failed(Throwable failure) {
        promise.failed(failure);
      }
    });
  }

  private static void connect(InetSocketAddress address, Promise<SocketChannel> promise) {
    SocketChannel channel = null;
    try {
      channel = SocketChannel.open();
      channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
      channel.configureBlocking(false);
      channel.connect(address);
      promise.succeeded(channel);
    } catch (IOException | RuntimeException failure) {
      closeQuietly(channel, failure);
      promise.failed(failure);
    }
  }

  private static void closeQuietly(SocketChannel channel, Exception failure) {
    if (channel == null) {
      return;
    }
    try {
      channel.close();
    } catch (IOException closeFailure) {
      failure.addSuppressed(closeFailure);
    }
  }

  @Override
  protected void onConnectSuccess(ConnectContext connectContext, UpstreamConnection upstreamConnection) {
    connecting.remove(connectContext.getRequest());
    super.onConnectSuccess(connectContext, upstreamConnection);
  }

  @Override
  protected void onConnectFailure(Request request, Response response, Callback callback, Throwable failure) {
    if (connecting.remove(request) == null) {
      return;
    }
    String subject = lines.of(request)
        .subject();
    if (decisions.closed()) {
      endUnanswered(request, subject, callback);
      return;
    }
    Optional<AddressRuleRefusal> refusal = AddressRuleRefusal.in(failure);
    if (refusal.isPresent()) {
      lines.of(request)
          .refused(subject, "address-rule " + refusal.get()
              .addressText());
      SandboxRefusal.write(request, response, callback);
      return;
    }
    int status = RefusalReason.status(failure);
    lines.of(request)
        .refused(subject, RefusalReason.upstream(failure, status));
    Response.writeError(request, response, callback, status);
  }

  @Override
  protected void doStop() throws Exception {
    for (Request request : List.copyOf(connecting.keySet())) {
      ConnectingTunnel still = connecting.remove(request);
      if (still != null) {
        endUnanswered(request, still.subject(), still.callback());
      }
    }
    super.doStop();
  }

  private void endUnanswered(Request request, String subject, Callback callback) {
    SandboxProxyClosedException closing = new SandboxProxyClosedException();
    lines.of(request)
        .unanswered(subject, RefusalReason.of(closing));
    callback.failed(closing);
  }
}
