package dev.marcinromanowski.warden.core;

import java.util.Optional;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.server.Request;

final class ExchangeSubject {

  private static final int ASCII_END = 0x80;

  private ExchangeSubject() {
  }

  static String of(Request request, Optional<SentTarget> sent) {
    String method = HttpMethod.CONNECT.is(request.getMethod()) ? "CONNECT" : "HTTP " + DiagnosticsTarget.method(request.getMethod());
    return method + " " + DiagnosticsTarget.spelled(target(request, sent));
  }

  static Optional<String> written(Optional<SentTarget> sent) {
    return sent.filter(read -> !read.written()
            .isEmpty() && read.written()
            .chars()
            .allMatch(unit -> unit < ASCII_END))
        .map(read -> (read.connect() ? "CONNECT" : "HTTP " + DiagnosticsTarget.method(read.method())) + " "
            + DiagnosticsTarget.spelled(read.written()));
  }

  static String target(Request request, Optional<SentTarget> sent) {
    HttpURI target = request.getHttpURI();
    return sent.flatMap(read -> read.named(target, hostSent(request)))
        .orElseGet(() -> HttpMethod.CONNECT.is(request.getMethod()) ? authority(target) : jettys(target));
  }

  private static boolean hostSent(Request request) {
    return request.getHeaders()
        .get(HttpHeader.HOST) != null;
  }

  private static String authority(HttpURI target) {
    return target.getAuthority() == null ? "" : target.getAuthority();
  }

  private static String jettys(HttpURI target) {
    String path = target.getPath() == null ? "" : target.getPath();
    boolean authority = target.getAuthority() != null && !target.getAuthority()
        .isEmpty();
    return authority ? target.getScheme() + "://" + target.getAuthority() + path : path;
  }
}
