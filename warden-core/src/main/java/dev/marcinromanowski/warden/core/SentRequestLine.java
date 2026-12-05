package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.Optional;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.http.HttpParser;
import org.eclipse.jetty.http.HttpVersion;

final class SentRequestLine implements HttpParser.RequestHandler {

  private String method;
  private String target;

  Optional<SentTarget> read() {
    return method == null ? Optional.empty() : Optional.of(new SentTarget(method, target));
  }

  @Override
  public void startRequest(String startedMethod, String uri, HttpVersion version) {
    method = startedMethod;
    target = uri;
  }

  @Override
  public boolean headerComplete() {
    return true;
  }

  @Override
  public boolean content(ByteBuffer item) {
    return true;
  }

  @Override
  public boolean contentComplete() {
    return true;
  }

  @Override
  public boolean messageComplete() {
    return true;
  }

  @Override
  public void parsedHeader(HttpField field) {
  }

  @Override
  public void earlyEOF() {
  }
}
