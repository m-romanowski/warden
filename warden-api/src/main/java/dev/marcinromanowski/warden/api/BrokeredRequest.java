package dev.marcinromanowski.warden.api;

import java.net.http.HttpHeaders;
import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.Flow;

/**
 * One request the payload sent to a {@link BrokeredUpstream}, as the matched route admitted it.
 *
 * @param method the method, exactly as matched
 * @param path the raw path, exactly as matched
 * @param query the raw query, empty when the request had none, an empty string for a bare {@code ?}
 * @param headers every end-to-end field, merged ignoring case under the first spelling sent, with the
 *     values in arrival order, and with every value one a JDK request builder accepts. Forward an allowlist
 *     of the fields your upstream needs, not every field, because a method, path or scope override such as
 *     {@code X-HTTP-Method-Override} or {@code X-Original-URL} would carry the credential past the route
 * @param bodyLength the body's declared length, empty for a chunked body
 * @param body the body, for a single subscriber, paced by demand, each buffer a fresh copy, and in total
 *     at most the upstream's request body limit. A hook that retries buffers it itself
 */
public record BrokeredRequest(
    String method,
    String path,
    Optional<String> query,
    HttpHeaders headers,
    OptionalLong bodyLength,
    Flow.Publisher<ByteBuffer> body
) {

  /** Checks that no component is null. */
  public BrokeredRequest {
    Preconditions.nonNull(method, "method");
    Preconditions.nonNull(path, "path");
    Preconditions.nonNull(query, "query");
    Preconditions.nonNull(headers, "headers");
    Preconditions.nonNull(bodyLength, "bodyLength");
    Preconditions.nonNull(body, "body");
  }
}
