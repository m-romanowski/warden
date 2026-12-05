package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.handler.ConnectHandler;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.HostPort;

final class SandboxConnectHandler extends ConnectHandler {

  private final List<NetworkRule> networkRules;
  private final Optional<NetworkAskHandler> askHandler;
  private final String attributionHint;
  private final Consumer<String> diagnostics;
  private final ThreadLocal<Boolean> preResolvedDecision = new ThreadLocal<>();

  SandboxConnectHandler(
      Handler handler,
      List<NetworkRule> networkRules,
      Optional<NetworkAskHandler> askHandler,
      String attributionHint,
      Consumer<String> diagnostics
  ) {
    super(handler);
    this.networkRules = List.copyOf(Preconditions.nonNull(networkRules, "networkRules"));
    this.askHandler = Preconditions.nonNull(askHandler, "askHandler");
    this.attributionHint = Preconditions.nonNull(attributionHint, "attributionHint");
    this.diagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
  }

  @Override
  protected void handleConnect(Request request, Response response, Callback callback, String serverAddress) {
    String host;
    int port;
    try {
      HostPort hostPort = new HostPort(serverAddress);
      host = hostPort.getHost();
      port = hostPort.getPort(80);
    } catch (IllegalArgumentException e) {
      onConnectFailure(request, response, callback, e);
      return;
    }
    String resolvedHost = host;
    int resolvedPort = port;
    CompletableFuture<Decision> pendingDecision =
        NetworkDecisions.resolve(networkRules, askHandler, attributionHint, resolvedHost, resolvedPort, getExecutor());
    pendingDecision.whenCompleteAsync(
        (decision, throwable) ->
        completeConnect(
            request, response, callback, serverAddress, resolvedHost, resolvedPort,
            throwable != null ? Decision.DENY : decision
        ),
        getExecutor()
    );
  }

  private void completeConnect(
      Request request,
      Response response,
      Callback callback,
      String serverAddress,
      String host,
      int port,
      Decision decision
  ) {
    diagnostics.accept("CONNECT " + host + ":" + port + " decision=" + decision);
    if (decision != Decision.ALLOW) {
      Response.writeError(
          request, response, callback, HttpStatus.FORBIDDEN_403,
          "host not allowed by sandbox network policy"
      );
      return;
    }
    preResolvedDecision.set(Boolean.TRUE);
    try {
      super.handleConnect(request, response, callback, serverAddress);
    } finally {
      preResolvedDecision.remove();
    }
  }

  @Override
  public boolean validateDestination(String host, int port) {
    Boolean preResolved = preResolvedDecision.get();
    if (preResolved != null) {
      return preResolved;
    }
    boolean allowed = NetworkRuleResolver.isAllowed(networkRules, host, port);
    diagnostics.accept("CONNECT " + host + ":" + port + " decision=" + (allowed ? "ALLOW" : "DENY"));
    return allowed;
  }

  @Override
  protected InetSocketAddress newConnectAddress(String host, int port) {
    InetAddress resolved = SandboxDnsResolution.resolveAndValidate(host);
    return new InetSocketAddress(resolved, port);
  }
}
