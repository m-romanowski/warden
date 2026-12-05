package dev.marcinromanowski.warden.core;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.handler.ErrorHandler;
import org.eclipse.jetty.util.Callback;

final class SandboxErrorHandler implements Request.Handler {

  private static final String JETTYS_PLACEHOLDER_METHOD = "BAD";
  private static final String JETTYS_PLACEHOLDER_PATH = "/badMessage";

  private final ExchangeLines lines;

  SandboxErrorHandler(ExchangeLines lines) {
    this.lines = Preconditions.nonNull(lines, "lines");
  }

  @Override
  public boolean handle(Request request, Response response, Callback callback) {
    if (request.getAttribute(ErrorHandler.ERROR_EXCEPTION) instanceof Throwable failure && RefusalReason.lineAlreadyWritten(failure)) {
      callback.failed(failure);
      return true;
    }
    ClientExchange exchange = lines.of(request);
    Optional<RawRequestHead> raw = exchange.refusedHead();
    String subject = raw.filter(RawRequestHead::namesaTarget)
        .map(RawRequestHead::subject)
        .or(() -> ExchangeSubject.written(exchange.sentTarget()))
        .or(() -> raw.map(RawRequestHead::subject))
        .orElseGet(() -> withoutTarget(request));
    if (lines.closing()) {
      exchange.unanswered(subject, exchange.unwritten());
      callback.failed(new SandboxProxyClosedException());
      return true;
    }
    Optional<Throwable> headRefusal = exchange.answersAgain();
    int status = response.getStatus();
    Optional<String> unreadable = raw.flatMap(RawRequestHead::unreadable);
    Optional<Throwable> failure = headRefusal.or(() -> Optional.ofNullable(request.getAttribute(ErrorHandler.ERROR_EXCEPTION))
        .filter(Throwable.class::isInstance)
        .map(Throwable.class::cast));
    if (unreadable.isPresent()) {
      exchange.refused(subject, status + " " + unreadable.get());
    } else if (failure.isPresent()) {
      exchange.refused(subject, status + " " + RefusalReason.of(failure.get()));
    }
    String text = status + " " + HttpStatus.getMessage(status) + "\n";
    SandboxRefusal.answer(request, response, callback, text.getBytes(StandardCharsets.UTF_8));
    return true;
  }

  static String withoutTarget(Request request) {
    return (readNoRequestLine(request) ? "HTTP" : method(request)) + " " + RawRequestHead.NO_TARGET;
  }

  private static boolean readNoRequestLine(Request request) {
    HttpURI target = request.getHttpURI();
    return JETTYS_PLACEHOLDER_METHOD.equals(request.getMethod()) && target != null
        && JETTYS_PLACEHOLDER_PATH.equals(target.getPath());
  }

  private static String method(Request request) {
    return HttpMethod.CONNECT.is(request.getMethod()) ? "CONNECT" : "HTTP " + DiagnosticsTarget.method(request.getMethod());
  }
}
