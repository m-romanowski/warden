package dev.marcinromanowski.warden.api;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * A sentinel host under {@code .invalid} that the payload reaches as {@code http://<host>} through warden's proxy, and the hook outside
 * the sandbox that answers it on the declared routes only. warden does not keep the payload off the real host. Put
 * {@code denyNetwork(host)} first. Use one object per launch, a request names no session. Any program that reaches the session's proxy
 * gets the hook's answer, so give the payload a random placeholder per launch as its key, compare it first in constant time and answer
 * 403 if it differs. The hook's client must not follow redirects ({@code HttpClient.Redirect.NEVER}, the JDK default), or one the
 * payload can steer carries the credential to a host the payload names. The payload's client must send the sentinel through the proxy,
 * and one that exempts it fails closed. Prefer exact routes. One credential usually spans every session of its user, so a prefix route
 * exposes whatever that credential can read, including other sessions' stored data.
 */
public final class BrokeredUpstream {

  /** The answer timeout unless overridden. */
  public static final Duration DEFAULT_ANSWER_TIMEOUT = Duration.ofMinutes(5);
  /** The shortest answer timeout. */
  public static final Duration MINIMUM_ANSWER_TIMEOUT = Duration.ofSeconds(1);
  /** The longest answer timeout. */
  public static final Duration MAXIMUM_ANSWER_TIMEOUT = Duration.ofHours(1);
  /** The body gap timeout unless overridden. */
  public static final Duration DEFAULT_BODY_GAP_TIMEOUT = Duration.ofMinutes(5);
  /** The shortest body gap timeout. */
  public static final Duration MINIMUM_BODY_GAP_TIMEOUT = Duration.ofSeconds(1);
  /** The longest body gap timeout. */
  public static final Duration MAXIMUM_BODY_GAP_TIMEOUT = Duration.ofHours(1);
  /** The request body limit unless overridden, 32 MiB. */
  public static final long DEFAULT_REQUEST_BODY_LIMIT = 32L * 1024 * 1024;
  /** The lowest request body limit, which admits only an empty body. */
  public static final long MINIMUM_REQUEST_BODY_LIMIT = 0;
  /** The highest request body limit, 1 GiB. */
  public static final long MAXIMUM_REQUEST_BODY_LIMIT = 1024L * 1024 * 1024;
  /** The live call limit unless overridden. */
  public static final int DEFAULT_LIVE_CALL_LIMIT = 32;
  /** The lowest live call limit. */
  public static final int MINIMUM_LIVE_CALL_LIMIT = 1;
  /** The highest live call limit. */
  public static final int MAXIMUM_LIVE_CALL_LIMIT = 1024;

  private static final String INVALID = "invalid";
  private static final Pattern HOST_AND_PORT = Pattern.compile("(\\[[^\\]]*]|[^:\\[\\]]+):[0-9]*");
  private static final Set<String> STRIPPED_RESPONSE_FIELDS =
      Set.of("set-cookie", "set-cookie2", "authentication-info", "proxy-authentication-info");

  private final String host;
  private final BrokeredRequestHandler handler;
  private final List<BrokeredRoute> routes;
  private final BrokeredTunables tunables;
  private final Set<String> keptResponseFields;

  private BrokeredUpstream(
      String host,
      BrokeredRequestHandler handler,
      List<BrokeredRoute> routes,
      BrokeredTunables tunables,
      Set<String> keptResponseFields
  ) {
    this.host = host;
    this.handler = handler;
    this.routes = List.copyOf(routes);
    this.tunables = tunables;
    this.keptResponseFields = Collections.unmodifiableSet(new TreeSet<>(keptResponseFields));
  }

  /**
   * A binding the payload reaches as {@code http://<host>} through warden's proxy, which {@code handler} answers on the declared
   * routes only.
   *
   * @param host one name under {@code .invalid}, read as {@link CanonicalHost} reads it
   * @param handler the hook that answers every admitted request
   * @param first the first route, so an upstream without a route cannot be written
   * @param more further routes
   * @return the upstream with the default tunables
   * @throws IllegalArgumentException if the host is not one name under {@code .invalid}, or a route is listed twice
   */
  public static BrokeredUpstream sentinel(String host, BrokeredRequestHandler handler, BrokeredRoute first, BrokeredRoute... more) {
    String sentinel = sentinelHost(host);
    Preconditions.nonNull(handler, "handler");
    Preconditions.nonNull(more, "more");
    BrokeredTunables defaults = new BrokeredTunables(
        DEFAULT_ANSWER_TIMEOUT, DEFAULT_BODY_GAP_TIMEOUT, DEFAULT_REQUEST_BODY_LIMIT, DEFAULT_LIVE_CALL_LIMIT
    );
    BrokeredUpstream upstream = new BrokeredUpstream(sentinel, handler, List.of(), defaults, Set.of());
    upstream = upstream.allowing(first);
    for (BrokeredRoute route : more) {
      upstream = upstream.allowing(route);
    }
    return upstream;
  }

  private static String sentinelHost(String spelling) {
    Preconditions.nonBlank(spelling, "host");
    if (HOST_AND_PORT.matcher(spelling)
        .matches()) {
      throw new IllegalArgumentException("sentinel host " + spelling + " names a port, and a sentinel is reached on port 80 only");
    }
    if (spelling.indexOf('*') >= 0) {
      throw new IllegalArgumentException("sentinel host " + spelling + " is a pattern, and a sentinel names one host");
    }
    CanonicalHost read;
    try {
      read = CanonicalHost.of(spelling);
    } catch (IllegalArgumentException unreadable) {
      throw new IllegalArgumentException("sentinel " + unreadable.getMessage(), unreadable);
    }
    if (INVALID.equals(read.text())) {
      throw new IllegalArgumentException("sentinel host " + spelling + " is the reserved name itself, not a name under it");
    }
    if (!read.inInvalidDomain()) {
      throw new IllegalArgumentException("sentinel host " + spelling + " is not under .invalid, so it could name a real host");
    }
    return read.text();
  }

  /**
   * A copy that also answers {@code route}.
   *
   * @param route the route to add
   * @return the copy
   * @throws IllegalArgumentException if the route is already listed
   */
  public BrokeredUpstream allowing(BrokeredRoute route) {
    Preconditions.nonNull(route, "route");
    if (routes.contains(route)) {
      throw new IllegalArgumentException("brokered upstream " + host + " lists route " + route + " twice");
    }
    List<BrokeredRoute> more = new ArrayList<>(routes);
    more.add(route);
    return new BrokeredUpstream(host, handler, more, tunables, keptResponseFields);
  }

  /**
   * A copy whose hook must answer with a response head within {@code timeout} of being called, or the client gets 504.
   * A client that goes away before the head, once its request was read, is noticed only when this timeout passes. Until then the hook's
   * call runs on and stays counted against the live call limit, so a longer timeout keeps an abandoned call longer.
   *
   * @param timeout from {@link #MINIMUM_ANSWER_TIMEOUT} to {@link #MAXIMUM_ANSWER_TIMEOUT}
   * @return the copy
   */
  public BrokeredUpstream withAnswerTimeout(Duration timeout) {
    Duration checked = within("answerTimeout", timeout, MINIMUM_ANSWER_TIMEOUT, MAXIMUM_ANSWER_TIMEOUT);
    return new BrokeredUpstream(host, handler, routes, tunables.withAnswerTimeout(checked), keptResponseFields);
  }

  /**
   * A copy whose hook may stay silent for at most {@code timeout} after a write completed, until its next batch or its end, or the
   * response is cut. A client that stops reading is cut at the proxy's fixed connector idle timeout instead.
   *
   * @param timeout from {@link #MINIMUM_BODY_GAP_TIMEOUT} to {@link #MAXIMUM_BODY_GAP_TIMEOUT}
   * @return the copy
   */
  public BrokeredUpstream withBodyGapTimeout(Duration timeout) {
    Duration checked = within("bodyGapTimeout", timeout, MINIMUM_BODY_GAP_TIMEOUT, MAXIMUM_BODY_GAP_TIMEOUT);
    return new BrokeredUpstream(host, handler, routes, tunables.withBodyGapTimeout(checked), keptResponseFields);
  }

  /**
   * A copy that hands the hook at most {@code limit} request body bytes. A larger declared length gets 413 before the hook is called,
   * and a chunked body past it ends the exchange with 413, or a cut after the head.
   *
   * @param limit from {@link #MINIMUM_REQUEST_BODY_LIMIT} to {@link #MAXIMUM_REQUEST_BODY_LIMIT}
   * @return the copy
   */
  public BrokeredUpstream withRequestBodyLimit(long limit) {
    if (limit < MINIMUM_REQUEST_BODY_LIMIT) {
      throw new IllegalArgumentException("requestBodyLimit " + limit + " is below " + MINIMUM_REQUEST_BODY_LIMIT);
    }
    if (limit > MAXIMUM_REQUEST_BODY_LIMIT) {
      throw new IllegalArgumentException("requestBodyLimit " + limit + " is above " + MAXIMUM_REQUEST_BODY_LIMIT);
    }
    return new BrokeredUpstream(host, handler, routes, tunables.withRequestBodyLimit(limit), keptResponseFields);
  }

  /**
   * A copy that answers 503 while {@code limit} exchanges are live. An exchange is live from the hook call until it has ended and
   * neither of its threads is in hook code, so a thread stuck in hook code past the exchange, or past the proxy's close, belongs to
   * the hook and stays counted.
   *
   * @param limit from {@link #MINIMUM_LIVE_CALL_LIMIT} to {@link #MAXIMUM_LIVE_CALL_LIMIT}
   * @return the copy
   */
  public BrokeredUpstream withLiveCallLimit(int limit) {
    if (limit < MINIMUM_LIVE_CALL_LIMIT) {
      throw new IllegalArgumentException("liveCallLimit " + limit + " is below " + MINIMUM_LIVE_CALL_LIMIT);
    }
    if (limit > MAXIMUM_LIVE_CALL_LIMIT) {
      throw new IllegalArgumentException("liveCallLimit " + limit + " is above " + MAXIMUM_LIVE_CALL_LIMIT);
    }
    return new BrokeredUpstream(host, handler, routes, tunables.withLiveCallLimit(limit), keptResponseFields);
  }

  /**
   * A copy that lets one of the four response fields warden strips through: {@code Set-Cookie}, {@code Set-Cookie2},
   * {@code Authentication-Info} or {@code Proxy-Authentication-Info}, named in any case.
   *
   * @param name the field to keep
   * @return the copy
   * @throws IllegalArgumentException for any other name
   */
  public BrokeredUpstream keepingResponseField(String name) {
    Preconditions.nonNull(name, "name");
    String field = name.toLowerCase(Locale.ROOT);
    if (!STRIPPED_RESPONSE_FIELDS.contains(field)) {
      throw new IllegalArgumentException("response field " + name + " is not one warden strips, so there is nothing to keep");
    }
    Set<String> kept = new TreeSet<>(keptResponseFields);
    kept.add(field);
    return new BrokeredUpstream(host, handler, routes, tunables, kept);
  }

  private static Duration within(String name, Duration value, Duration minimum, Duration maximum) {
    Preconditions.nonNull(value, name);
    if (value.compareTo(minimum) < 0) {
      throw new IllegalArgumentException(name + " " + value + " is below " + minimum);
    }
    if (value.compareTo(maximum) > 0) {
      throw new IllegalArgumentException(name + " " + value + " is above " + maximum);
    }
    return value;
  }

  /**
   * The sentinel host, in its canonical spelling.
   *
   * @return the host
   */
  public String host() {
    return host;
  }

  /**
   * The URI the payload reaches the sentinel at, {@code http://<host>}.
   *
   * @return the base URI
   */
  public URI baseUri() {
    return URI.create("http://" + host);
  }

  /**
   * The hook.
   *
   * @return the hook
   */
  public BrokeredRequestHandler handler() {
    return handler;
  }

  /**
   * The routes, in the order they were declared.
   *
   * @return the routes
   */
  public List<BrokeredRoute> routes() {
    return routes;
  }

  /**
   * The answer timeout.
   *
   * @return the answer timeout
   */
  public Duration answerTimeout() {
    return tunables.answerTimeout();
  }

  /**
   * The body gap timeout.
   *
   * @return the body gap timeout
   */
  public Duration bodyGapTimeout() {
    return tunables.bodyGapTimeout();
  }

  /**
   * The request body limit, in bytes.
   *
   * @return the request body limit
   */
  public long requestBodyLimit() {
    return tunables.requestBodyLimit();
  }

  /**
   * The live call limit.
   *
   * @return the live call limit
   */
  public int liveCallLimit() {
    return tunables.liveCallLimit();
  }

  /**
   * The stripped response fields this upstream lets through, in lower case.
   *
   * @return the kept fields
   */
  public Set<String> keptResponseFields() {
    return keptResponseFields;
  }

  @Override
  public String toString() {
    return "BrokeredUpstream[" + host + " " + routes + "]";
  }
}
