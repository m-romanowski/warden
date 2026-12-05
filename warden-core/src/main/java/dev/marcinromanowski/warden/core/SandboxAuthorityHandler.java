package dev.marcinromanowski.warden.core;

import java.util.Optional;
import org.eclipse.jetty.http.HttpException;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.HostPort;
import org.eclipse.jetty.util.URIUtil;

final class SandboxAuthorityHandler extends Handler.Wrapper {

  private final ExchangeLines lines;
  private final PendingCallbacks pending;

  SandboxAuthorityHandler(Handler handler, ExchangeLines lines, PendingCallbacks pending) {
    super(handler);
    this.lines = Preconditions.nonNull(lines, "lines");
    this.pending = Preconditions.nonNull(pending, "pending");
  }

  @Override
  public boolean handle(Request request, Response response, Callback given) throws Exception {
    Callback callback = pending.track(request, given);
    ClientExchange exchange = lines.of(request);
    if (exchange.sentTarget()
        .isEmpty()) {
      Optional<RawRequestHead> unreadable = exchange.refusedHead()
          .filter(head -> head.unreadable()
              .isPresent());
      exchange.refused(
          unreadable.map(RawRequestHead::subject)
              .orElseGet(() -> SandboxErrorHandler.withoutTarget(request)),
          HttpStatus.BAD_REQUEST_400 + " " + unreadable.flatMap(RawRequestHead::unreadable)
              .orElse(RefusalReason.HEAD_NOT_READ)
      );
      SandboxRefusal.endConnection(request, response, callback, HttpStatus.BAD_REQUEST_400);
      return true;
    }
    if (!hostAgreesWithTarget(request) && !hostIsTheTunnelTargetWithoutBrackets(request)) {
      throw new HttpException.RuntimeException(
          HttpStatus.BAD_REQUEST_400, "the Host header names another host than the request target"
      );
    }
    return super.handle(request, response, callback);
  }

  private boolean hostIsTheTunnelTargetWithoutBrackets(Request request) {
    String host = request.getHeaders()
        .get(HttpHeader.HOST);
    return host != null && lines.of(request)
        .sentTarget()
        .filter(sent -> sent.namesItselfWithoutBrackets(host))
        .isPresent();
  }

  private static boolean hostAgreesWithTarget(Request request) {
    HttpURI target = request.getHttpURI();
    String authority = target.getAuthority();
    String host = request.getHeaders()
        .get(HttpHeader.HOST);
    if (authority == null || host == null || authority.equalsIgnoreCase(host)) {
      return true;
    }
    HostPort hostPort = new HostPort(host);
    if (HttpMethod.CONNECT.is(request.getMethod()) && !hostPort.hasPort()) {
      return hostPort.getHost()
          .equalsIgnoreCase(target.getHost());
    }
    int defaultPort = URIUtil.getDefaultPortForScheme(target.getScheme());
    int targetPort = target.getPort() > 0 ? target.getPort() : defaultPort;
    int hostHeaderPort = hostPort.getPort() > 0 ? hostPort.getPort() : defaultPort;
    return targetPort == hostHeaderPort && hostPort.getHost()
        .equalsIgnoreCase(target.getHost());
  }
}
