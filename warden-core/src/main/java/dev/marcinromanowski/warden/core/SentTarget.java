package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.Optional;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpParser;
import org.eclipse.jetty.http.HttpURI;

record SentTarget(String method, String target) {

  private static final String AUTHORITY_ENDS = "/?#";
  private static final String QUERY_STARTS = "?#";

  static Optional<SentTarget> of(byte[] head, int maximumHead, HttpCompliance compliance) {
    SentRequestLine line = new SentRequestLine();
    HttpParser parser = new HttpParser(line, maximumHead, compliance);
    parser.parseNext(ByteBuffer.wrap(head));
    return line.read();
  }

  boolean connect() {
    return HttpMethod.CONNECT.is(method);
  }

  String written() {
    int end = 0;
    while (end < target.length() && QUERY_STARTS.indexOf(target.charAt(end)) < 0) {
      end++;
    }
    return target.substring(0, end);
  }

  boolean namesItselfWithoutBrackets(String host) {
    int closing = target.indexOf(']');
    return connect() && target.startsWith("[") && closing > 0
        && host.equals(target.substring(1, closing) + target.substring(closing + 1));
  }

  Optional<String> authority() {
    boolean sentAuthority = read()
        .map(HttpURI::hasAuthority)
        .orElse(false);
    if (!sentAuthority) {
      return Optional.empty();
    }
    int start = target.indexOf("//") + 2;
    int end = start;
    while (end < target.length() && AUTHORITY_ENDS.indexOf(target.charAt(end)) < 0) {
      end++;
    }
    return Optional.of(target.substring(start, end));
  }

  Optional<String> named(HttpURI jettys, boolean hostSent) {
    Optional<HttpURI> reading = read();
    if (reading.isEmpty()) {
      return Optional.empty();
    }
    HttpURI read = reading.get();
    if (connect()) {
      return Optional.of(read.getUser() == null ? target : String.valueOf(read.getAuthority()));
    }
    String path = read.getPath() == null ? "" : read.getPath();
    String scheme = read.getScheme() == null ? "" : read.getScheme() + ":";
    if (read.hasAuthority()) {
      return Optional.of(scheme + "//" + read.getAuthority() + path);
    }
    boolean hostFilled = jettys.getAuthority() != null && !jettys.getAuthority()
        .isEmpty();
    if (hostSent && hostFilled && path.startsWith("/")) {
      return Optional.of(jettys.getScheme() + "://" + jettys.getAuthority() + path);
    }
    return Optional.of(scheme + path);
  }

  private Optional<HttpURI> read() {
    try {
      return Optional.of(HttpURI.build(method, target));
    } catch (IllegalArgumentException unreadable) {
      return Optional.empty();
    }
  }
}
