package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.Result;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpHeaderValue;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.proxy.ProxyHandler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler;

final class SandboxForwardProxyHandler extends ProxyHandler.Forward {

  private static final Map<String, Integer> DEFAULT_PORTS = Map.of("http", 80);
  private static final long DESTINATION_IDLE_MILLIS = 60_000;
  private static final String UPSTREAM_TARGET = SandboxForwardProxyHandler.class.getName() + ".upstreamTarget";
  private static final String UNSENT_VIA_HOST = "unsent";
  private static final String UPLOAD_FAILED = SandboxForwardProxyHandler.class.getName() + ".uploadFailed";
  private static final String ANSWER_HEAD = SandboxForwardProxyHandler.class.getName() + ".answerHead";

  private final NetworkDecisions decisions;
  private final Executor executor;
  private final ExchangeLines lines;
  private final AddressRuleResolver upstreamResolver;
  private final ProxyOwnAddress ownAddress;

  SandboxForwardProxyHandler(
      NetworkDecisions decisions,
      Executor executor,
      ExchangeLines lines,
      AddressRuleResolver upstreamResolver,
      ProxyOwnAddress ownAddress
  ) {
    this.decisions = Preconditions.nonNull(decisions, "decisions");
    this.executor = Preconditions.nonNull(executor, "executor");
    this.lines = Preconditions.nonNull(lines, "lines");
    this.upstreamResolver = Preconditions.nonNull(upstreamResolver, "upstreamResolver");
    this.ownAddress = Preconditions.nonNull(ownAddress, "ownAddress");
    setViaHost(UNSENT_VIA_HOST);
  }

  @Override
  protected void configureHttpClient(HttpClient httpClient) {
    super.configureHttpClient(httpClient);
    httpClient.setScheduler(new ScheduledExecutorScheduler("warden-proxy-client-scheduler", true));
    httpClient.setSocketAddressResolver(upstreamResolver);
    httpClient.setUserAgentField(null);
    httpClient.setDefaultRequestContentType(null);
    httpClient.setDestinationIdleTimeout(DESTINATION_IDLE_MILLIS);
    httpClient.getClientConnector()
        .setSelectors(SandboxProxyServer.CLIENT_SELECTORS);
    httpClient.getHttpClientTransport()
        .setConnectionPoolFactory(destination -> new OneExchangeConnectionPool(destination, httpClient.getMaxConnectionsPerDestination()));
  }

  @Override
  protected void addProxyHeaders(Request clientToProxyRequest, org.eclipse.jetty.client.Request proxyToServerRequest) {
  }

  @Override
  public boolean handle(Request request, Response response, Callback callback) {
    HttpURI httpUri = request.getHttpURI();
    if (!portsReadable(request)) {
      ClientExchange exchange = lines.of(request);
      String subject = exchange.refusedHead()
          .filter(RawRequestHead::namesaTarget)
          .map(RawRequestHead::subject)
          .or(() -> ExchangeSubject.written(exchange.sentTarget()))
          .orElseGet(exchange::subject);
      exchange.refused(subject, HttpStatus.BAD_REQUEST_400 + " " + RefusalReason.BAD_PORT);
      Response.writeError(request, response, callback, HttpStatus.BAD_REQUEST_400);
      return true;
    }
    Optional<CanonicalHost> readHost = readHost(httpUri);
    if (readHost.isEmpty()) {
      return refuseUnforwardable(request, response, callback);
    }
    CanonicalHost host = readHost.get();
    if (host.inInvalidDomain()) {
      ClientExchange exchange = lines.of(request);
      exchange.refused(exchange.subject(), HttpStatus.FORBIDDEN_403 + " " + RefusalReason.RESERVED_FORWARD);
      SandboxRefusal.write(request, response, callback);
      return true;
    }
    Integer defaultPort = DEFAULT_PORTS.get(httpUri.getScheme()
        .toLowerCase(Locale.ROOT));
    if (defaultPort == null) {
      ClientExchange exchange = lines.of(request);
      exchange.refused(exchange.subject(), HttpStatus.FORBIDDEN_403 + " the forward path carries http alone");
      SandboxRefusal.write(request, response, callback);
      return true;
    }
    int port = httpUri.getPort() > 0 ? httpUri.getPort() : defaultPort;
    if (ownAddress.refusedAsTarget(request, response, callback, host, port)) {
      return true;
    }
    Optional<HttpURI> upstreamTarget = carriedTarget(httpUri, host);
    if (upstreamTarget.isEmpty()) {
      return refuseUnforwardable(request, response, callback);
    }
    request.setAttribute(UPSTREAM_TARGET, upstreamTarget.get());
    CompletableFuture<Decision> pendingDecision = decisions.decide(host, port);
    pendingDecision.whenCompleteAsync(
        (decision, throwable) ->
        completeForward(
            request, response, callback,
            throwable != null ? Decision.DENY : decision
        ),
        executor
    );
    return true;
  }

  private void completeForward(Request request, Response response, Callback callback, Decision decision) {
    if (decisions.closed()) {
      endUnanswered(request, callback);
      return;
    }
    try {
      ClientExchange exchange = lines.of(request);
      if (decision != Decision.ALLOW) {
        exchange.denied(exchange.subject());
        SandboxRefusal.write(request, response, callback);
        return;
      }
      lines.decided(exchange.subject() + " decision=" + decision);
      super.handle(request, response, callback);
    } catch (RuntimeException | Error failure) {
      Response.writeError(request, response, callback, HttpStatus.BAD_GATEWAY_502, null, failure);
    }
  }

  private boolean refuseUnforwardable(Request request, Response response, Callback callback) {
    ClientExchange exchange = lines.of(request);
    exchange.refused(exchange.subject(), "unforwardable");
    Response.writeError(request, response, callback, HttpStatus.BAD_REQUEST_400);
    return true;
  }

  private boolean portsReadable(Request request) {
    boolean target = lines.of(request)
        .sentTarget()
        .flatMap(SentTarget::authority)
        .map(SentPort::readable)
        .orElse(true);
    String host = request.getHeaders()
        .get(HttpHeader.HOST);
    return target && (host == null || SentPort.readable(host));
  }

  private static Optional<CanonicalHost> readHost(HttpURI httpUri) {
    try {
      return Optional.of(CanonicalHost.of(httpUri.getHost()));
    } catch (IllegalArgumentException unreadable) {
      return Optional.empty();
    }
  }

  private static Optional<HttpURI> carriedTarget(HttpURI httpUri, CanonicalHost host) {
    try {
      HttpURI target = HttpURI.build(httpUri)
          .host(host.uriHost())
          .asImmutable();
      return target.toURI()
          .getHost() != null ? Optional.of(target) : Optional.empty();
    } catch (IllegalArgumentException unparseable) {
      return Optional.empty();
    }
  }

  @Override
  protected void sendProxyToServerRequest(
      Request clientToProxyRequest,
      org.eclipse.jetty.client.Request proxyToServerRequest,
      Response proxyToClientResponse,
      Callback proxyToClientCallback
  ) {
    UntypedRequestContent.forward(proxyToServerRequest, lines.of(clientToProxyRequest));
    super.sendProxyToServerRequest(clientToProxyRequest, proxyToServerRequest, proxyToClientResponse, proxyToClientCallback);
  }

  @Override
  protected void onServerToProxyResponseFailure(
      Request clientToProxyRequest,
      org.eclipse.jetty.client.Request proxyToServerRequest,
      org.eclipse.jetty.client.Response serverToProxyResponse,
      Response proxyToClientResponse,
      Callback proxyToClientCallback,
      Throwable failure
  ) {
    ClientExchange exchange = lines.of(clientToProxyRequest);
    String subject = exchange.subject();
    if (!proxyToClientResponse.isCommitted()) {
      proxyToClientResponse.reset();
    }
    if (decisions.closed() && !proxyToClientResponse.isCommitted()) {
      endUnanswered(clientToProxyRequest, proxyToClientCallback);
      return;
    }
    Optional<AddressRuleRefusal> refusal = AddressRuleRefusal.in(failure);
    if (refusal.isPresent()) {
      exchange.refused(subject, "address-rule " + refusal.get()
          .addressText());
      SandboxRefusal.write(clientToProxyRequest, proxyToClientResponse, proxyToClientCallback);
      return;
    }
    Optional<Throwable> clientFailure = exchange.upload()
        .flatMap(UntypedRequestContent::readFailure);
    if (clientFailure.isPresent() && !proxyToClientResponse.isCommitted()) {
      refuseForTheClientsRequest(
          clientToProxyRequest, proxyToServerRequest, serverToProxyResponse, proxyToClientResponse, proxyToClientCallback,
          clientFailure.get()
      );
      return;
    }
    Throwable reason = decisions.closed() ? new SandboxProxyClosedException() : failure;
    if (proxyToClientResponse.isCommitted()) {
      exchange.failedAfterHead(subject, RefusalReason.afterHead(reason));
      super.onServerToProxyResponseFailure(
          clientToProxyRequest, proxyToServerRequest, serverToProxyResponse, proxyToClientResponse,
          proxyToClientCallback, failure
      );
      return;
    }
    int status = RefusalReason.status(failure);
    exchange.refused(subject, answeredBeforeTheUploadFailed(clientToProxyRequest)
        .map(answered -> status + " " + RefusalReason.answeredBeforeTheUploadFailed(answered))
        .orElseGet(() -> RefusalReason.upstream(reason, status)));
    Response.writeError(
        clientToProxyRequest, proxyToClientResponse, answered(
            clientToProxyRequest, proxyToServerRequest, serverToProxyResponse, proxyToClientResponse, proxyToClientCallback
        ), status
    );
  }

  private static Optional<Integer> answeredBeforeTheUploadFailed(Request clientToProxyRequest) {
    boolean uploadFailed = clientToProxyRequest.getAttribute(UPLOAD_FAILED) != null;
    return clientToProxyRequest.getAttribute(ANSWER_HEAD) instanceof Integer answered && uploadFailed ? Optional.of(answered)
        : Optional.empty();
  }

  @Override
  protected org.eclipse.jetty.client.Response.CompleteListener newServerToProxyResponseListener(
      Request clientToProxyRequest,
      org.eclipse.jetty.client.Request proxyToServerRequest,
      Response proxyToClientResponse,
      Callback proxyToClientCallback
  ) {
    return new ProxyResponseListener(clientToProxyRequest, proxyToServerRequest, proxyToClientResponse, proxyToClientCallback) {
      @Override
      public void onHeaders(org.eclipse.jetty.client.Response response) {
        if (!HttpStatus.isInformational(response.getStatus())) {
          clientToProxyRequest.setAttribute(ANSWER_HEAD, response.getStatus());
        }
        super.onHeaders(response);
        if (canHaveaBody(clientToProxyRequest, response.getStatus()) && !proxyToClientResponse.getHeaders()
            .contains(HttpHeader.CONTENT_LENGTH)) {
          proxyToClientResponse.getHeaders()
              .put(HttpHeader.TRANSFER_ENCODING, HttpHeaderValue.CHUNKED);
        }
      }

      @Override
      public void onComplete(Result result) {
        if (result.getRequestFailure() != null) {
          clientToProxyRequest.setAttribute(UPLOAD_FAILED, result.getRequestFailure());
        }
        super.onComplete(result);
      }
    };
  }

  private static boolean canHaveaBody(Request clientToProxyRequest, int status) {
    return !HttpMethod.HEAD.is(clientToProxyRequest.getMethod()) && !HttpStatus.isInformational(status)
        && status != HttpStatus.NO_CONTENT_204 && status != HttpStatus.NOT_MODIFIED_304;
  }

  private void endUnanswered(Request request, Callback callback) {
    SandboxProxyClosedException closing = new SandboxProxyClosedException();
    ClientExchange exchange = lines.of(request);
    exchange.unanswered(exchange.subject(), RefusalReason.of(closing));
    callback.failed(closing);
  }

  private void refuseForTheClientsRequest(
      Request clientToProxyRequest,
      org.eclipse.jetty.client.Request proxyToServerRequest,
      org.eclipse.jetty.client.Response serverToProxyResponse,
      Response proxyToClientResponse,
      Callback proxyToClientCallback,
      Throwable clientFailure
  ) {
    ClientExchange exchange = lines.of(clientToProxyRequest);
    String subject = exchange.subject();
    if (wentAway(clientToProxyRequest)) {
      exchange.unanswered(subject, RefusalReason.CLIENTS_REQUEST);
      proxyToClientCallback.failed(new LineWrittenException(clientFailure));
      return;
    }
    exchange.refused(subject, HttpStatus.BAD_GATEWAY_502 + " " + RefusalReason.CLIENTS_REQUEST);
    Response.writeError(
        clientToProxyRequest, proxyToClientResponse, answered(
            clientToProxyRequest, proxyToServerRequest, serverToProxyResponse, proxyToClientResponse, proxyToClientCallback
        ), HttpStatus.BAD_GATEWAY_502
    );
  }

  private static boolean wentAway(Request clientToProxyRequest) {
    EndPoint client = clientToProxyRequest.getConnectionMetaData()
        .getConnection()
        .getEndPoint();
    return !client.isOpen() || client.isInputShutdown();
  }

  private Callback answered(
      Request clientToProxyRequest,
      org.eclipse.jetty.client.Request proxyToServerRequest,
      org.eclipse.jetty.client.Response serverToProxyResponse,
      Response proxyToClientResponse,
      Callback proxyToClientCallback
  ) {
    return Callback.from(
        () -> onProxyToClientResponseComplete(
            clientToProxyRequest, proxyToServerRequest, serverToProxyResponse, proxyToClientResponse, proxyToClientCallback
        ),
        writeFailure -> onProxyToClientResponseFailure(
            clientToProxyRequest, proxyToServerRequest, serverToProxyResponse, proxyToClientResponse, proxyToClientCallback,
            writeFailure
        )
    );
  }

  @Override
  protected HttpURI rewriteHttpURI(Request clientToProxyRequest) {
    return (HttpURI) clientToProxyRequest.getAttribute(UPSTREAM_TARGET);
  }

}
