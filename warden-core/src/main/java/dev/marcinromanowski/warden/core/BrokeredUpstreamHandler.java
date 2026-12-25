package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.CanonicalHost;
import java.net.http.HttpHeaders;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;

final class BrokeredUpstreamHandler extends Handler.Wrapper {

  private static final String PLAIN_HTTP = "http";
  private static final int PLAIN_HTTP_PORT = 80;
  private static final String AUTHORITY_STARTS = "://";

  private final ExchangeLines lines;
  private final Map<String, BrokeredUpstream> bound;
  private final Map<String, BrokeredLiveCalls> liveCalls;
  private final BrokeredExchanges exchanges;

  BrokeredUpstreamHandler(Handler handler, ExchangeLines lines, List<BrokeredUpstream> upstreams) {
    this(handler, lines, upstreams, BrokeredUpstreamHandler::undelayed);
  }

  BrokeredUpstreamHandler(
      Handler handler,
      ExchangeLines lines,
      List<BrokeredUpstream> upstreams,
      Consumer<BrokeredState> beforeDecision
  ) {
    super(handler);
    this.lines = Preconditions.nonNull(lines, "lines");
    this.bound = Preconditions.nonNull(upstreams, "upstreams")
        .stream()
        .collect(Collectors.toUnmodifiableMap(BrokeredUpstream::host, Function.identity()));
    this.liveCalls = upstreams.stream()
        .collect(Collectors.toUnmodifiableMap(BrokeredUpstream::host, upstream -> new BrokeredLiveCalls(upstream.liveCallLimit())));
    this.exchanges = new BrokeredExchanges(lines, beforeDecision);
  }

  @Override
  public boolean handle(Request request, Response response, Callback callback) throws Exception {
    if (bound.isEmpty() || HttpMethod.CONNECT.is(request.getMethod())) {
      return super.handle(request, response, callback);
    }
    ClientExchange exchange = lines.of(request);
    Optional<BrokeredUpstream> upstream = readHost(request.getHttpURI())
        .filter(host -> portsReadable(request, exchange))
        .map(host -> bound.get(host.text()));
    Optional<SentTarget> sent = exchange.sentTarget();
    if (upstream.isEmpty() || sent.isEmpty()) {
      return super.handle(request, response, callback);
    }
    dispatch(request, response, callback, exchange, upstream.get());
    return true;
  }

  private void dispatch(Request request, Response response, Callback callback, ClientExchange exchange, BrokeredUpstream upstream) {
    SentTarget sent = exchange.sentTarget()
        .orElseThrow();
    HttpURI target = request.getHttpURI();
    if (disagrees(sent, request)) {
      refuse(exchange, HttpStatus.BAD_REQUEST_400, RefusalReason.BROKERED_DISAGREES);
      SandboxRefusal.endConnection(request, response, callback, HttpStatus.BAD_REQUEST_400);
      return;
    }
    if (!PLAIN_HTTP.equalsIgnoreCase(target.getScheme())) {
      refuse(exchange, HttpStatus.FORBIDDEN_403, RefusalReason.BROKERED_SCHEME);
      SandboxRefusal.write(request, response, callback);
      return;
    }
    if (target.getPort() > 0 && target.getPort() != PLAIN_HTTP_PORT) {
      refuse(exchange, HttpStatus.FORBIDDEN_403, RefusalReason.BROKERED_PORT);
      SandboxRefusal.write(request, response, callback);
      return;
    }
    Optional<BrokeredPath> path = BrokeredPath.of(sent);
    if (path.isEmpty()) {
      refuse(exchange, HttpStatus.FORBIDDEN_403, RefusalReason.BROKERED_PATH);
      SandboxRefusal.writePath(request, response, callback);
      return;
    }
    if (!path.get()
        .matchedBy(upstream.routes(), sent.method())) {
      refuse(exchange, HttpStatus.FORBIDDEN_403, RefusalReason.BROKERED_ROUTE);
      SandboxRefusal.writePath(request, response, callback);
      return;
    }
    admit(request, response, callback, exchange, new BrokeredTarget(upstream, sent.method(), path.get(),
        BrokeredFields.request(request.getHeaders())));
  }

  private void admit(Request request, Response response, Callback callback, ClientExchange exchange, BrokeredTarget target) {
    BrokeredUpstream upstream = target.upstream();
    int refusal = refusalBeforeTheHook(request, target.fields(), upstream);
    if (refusal != 0) {
      SandboxRefusal.endConnection(request, response, callback, refusal);
      return;
    }
    BrokeredLiveCalls live = liveCalls.get(upstream.host());
    if (!live.tryStart()) {
      refuse(exchange, HttpStatus.SERVICE_UNAVAILABLE_503, RefusalReason.BROKERED_LIVE_CALLS);
      SandboxRefusal.endConnection(request, response, callback, HttpStatus.SERVICE_UNAVAILABLE_503);
      return;
    }
    lines.brokered(exchange.subject());
    new BrokeredExchange(request, response, callback, exchange, target, exchanges, live)
        .start();
  }

  private int refusalBeforeTheHook(Request request, HttpHeaders fields, BrokeredUpstream upstream) {
    ClientExchange exchange = lines.of(request);
    if (BrokeredFields.upgrades(request.getHeaders())) {
      refuse(exchange, HttpStatus.NOT_IMPLEMENTED_501, RefusalReason.BROKERED_UPGRADE);
      return HttpStatus.NOT_IMPLEMENTED_501;
    }
    if (BrokeredFields.unsendable(fields)) {
      refuse(exchange, HttpStatus.BAD_REQUEST_400, RefusalReason.BROKERED_FIELD);
      return HttpStatus.BAD_REQUEST_400;
    }
    if (request.getLength() > upstream.requestBodyLimit()) {
      refuse(exchange, HttpStatus.PAYLOAD_TOO_LARGE_413, RefusalReason.BROKERED_TOO_LARGE);
      return HttpStatus.PAYLOAD_TOO_LARGE_413;
    }
    return 0;
  }

  private static void refuse(ClientExchange exchange, int status, String words) {
    exchange.refused(exchange.subject(), status + " " + words);
  }

  private static boolean disagrees(SentTarget sent, Request request) {
    if (!sent.method()
        .equals(request.getMethod())) {
      return true;
    }
    Optional<String> authority = sent.authority();
    if (authority.isEmpty()) {
      return false;
    }
    HttpURI target = request.getHttpURI();
    String written = sent.target();
    String scheme = written.substring(0, Math.max(0, written.indexOf(AUTHORITY_STARTS)));
    return !scheme.equalsIgnoreCase(String.valueOf(target.getScheme())) || !authority.get()
        .equalsIgnoreCase(String.valueOf(target.getAuthority()));
  }

  private static boolean portsReadable(Request request, ClientExchange exchange) {
    boolean target = exchange.sentTarget()
        .flatMap(SentTarget::authority)
        .map(SentPort::readable)
        .orElse(true);
    String host = request.getHeaders()
        .get(HttpHeader.HOST);
    return target && (host == null || SentPort.readable(host));
  }

  private static Optional<CanonicalHost> readHost(HttpURI target) {
    try {
      return Optional.ofNullable(target.getHost())
          .map(CanonicalHost::of);
    } catch (IllegalArgumentException unreadable) {
      return Optional.empty();
    }
  }

  private static void undelayed(BrokeredState next) {
    Preconditions.nonNull(next, "next");
  }

  @Override
  protected void doStop() throws Exception {
    exchanges.closeEvery();
    super.doStop();
  }

  BrokeredExchanges exchanges() {
    return exchanges;
  }

  int liveCalls(String host) {
    return liveCalls.get(host)
        .live();
  }
}
