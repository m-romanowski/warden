package dev.marcinromanowski.warden.api;

import java.net.http.HttpHeaders;
import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.Flow;

/**
 * One request the payload sent to a {@link BrokeredUpstream}, as the matched route admitted it. Its text names no
 * field value.
 */
public final class BrokeredRequest {

  private final String method;
  private final String path;
  private final Optional<String> query;
  private final HttpHeaders headers;
  private final OptionalLong bodyLength;
  private final Flow.Publisher<ByteBuffer> body;

  private BrokeredRequest(
      String method,
      String path,
      Optional<String> query,
      HttpHeaders headers,
      OptionalLong bodyLength,
      Flow.Publisher<ByteBuffer> body
  ) {
    this.method = Preconditions.nonNull(method, "method");
    this.path = Preconditions.nonNull(path, "path");
    this.query = Preconditions.nonNull(query, "query");
    this.headers = Preconditions.nonNull(headers, "headers");
    this.bodyLength = Preconditions.nonNull(bodyLength, "bodyLength");
    this.body = Preconditions.nonNull(body, "body");
  }

  /**
   * A request as warden hands it to a hook, for a test of the hook.
   *
   * @param method the method
   * @param path the raw path
   * @param query the raw query, empty when the request had none
   * @param headers the end-to-end fields
   * @param bodyLength the body's declared length, empty for a chunked body
   * @param body the body
   * @return the request
   */
  public static BrokeredRequest of(
      String method,
      String path,
      Optional<String> query,
      HttpHeaders headers,
      OptionalLong bodyLength,
      Flow.Publisher<ByteBuffer> body
  ) {
    return new BrokeredRequest(method, path, query, headers, bodyLength, body);
  }

  /**
   * The method, exactly as matched.
   *
   * @return the method
   */
  public String method() {
    return method;
  }

  /**
   * The raw path, exactly as matched.
   *
   * @return the path
   */
  public String path() {
    return path;
  }

  /**
   * The raw query, empty when the request had none, an empty string for a bare {@code ?}.
   *
   * @return the query
   */
  public Optional<String> query() {
    return query;
  }

  /**
   * Every end-to-end field, merged ignoring case under the first spelling sent, with the values in arrival order, and
   * with every value one a JDK request builder accepts. Forward an allowlist of the fields your upstream needs, not
   * every field, because a method, path or scope override such as {@code X-HTTP-Method-Override} or
   * {@code X-Original-URL} would carry the credential past the route.
   *
   * @return the fields, the payload's placeholder credential among them
   */
  public HttpHeaders headers() {
    return headers;
  }

  /**
   * The body's declared length, empty for a chunked body.
   *
   * @return the length
   */
  public OptionalLong bodyLength() {
    return bodyLength;
  }

  /**
   * The body, for a single subscriber, paced by demand, each buffer a fresh copy, and in total at most the upstream's
   * request body limit. A hook that retries buffers it itself.
   *
   * @return the body
   */
  public Flow.Publisher<ByteBuffer> body() {
    return body;
  }
}
