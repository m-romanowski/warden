package dev.marcinromanowski.warden.api;

import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * One method and one raw path a {@link BrokeredUpstream} answers. A request path is matched byte for
 * byte as the client sent it, before any decoding, so a spelling of the same path in other bytes can
 * only fail to match. warden refuses a request path whose segments a reader could turn into another
 * path by decoding escapes, by NFKC normalisation, by dropping ignorable characters or by trimming trailing dots and
 * white space, and a reader that maps a path any further way is outside that guarantee. Routes are equal by value and print as
 * {@code POST /v1/responses}, {@code GET /v1/models/*} for a prefix, and with {@code ?*} when they
 * admit a query.
 */
public final class BrokeredRoute {

  private static final Set<String> ECHOING = Set.of("TRACE", "TRACK");
  private static final String TUNNEL = "CONNECT";
  private static final String PLAIN_PUNCTUATION = "-._~!$&'()*+,=:@/";
  private static final char FIRST_VISIBLE = '!';
  private static final char LAST_VISIBLE = '~';

  private final String method;
  private final String path;
  private final boolean prefix;
  private final boolean query;

  private BrokeredRoute(String method, String path, boolean prefix, boolean query) {
    this.method = method;
    this.path = path;
    this.prefix = prefix;
    this.query = query;
  }

  /**
   * A route for one method and a raw path equal byte for byte to {@code path}, with no query.
   *
   * @param method the method, matched exactly, case included
   * @param path a path in the plain grammar
   * @return the route
   * @throws IllegalArgumentException if the method is no token, echoes the request or opens a tunnel,
   *     or the path is outside the plain grammar
   */
  public static BrokeredRoute exact(String method, String path) {
    return new BrokeredRoute(checkedMethod(method), checkedPath(path), false, false);
  }

  /**
   * A route for one method and every raw path that starts with {@code path}, with no query.
   *
   * @param method the method, matched exactly, case included
   * @param path a path in the plain grammar that ends in {@code /}
   * @return the route
   * @throws IllegalArgumentException as {@link #exact(String, String)} does, and if the path does not
   *     end in {@code /}
   */
  public static BrokeredRoute prefix(String method, String path) {
    String checked = checkedPath(path);
    if (!checked.endsWith("/")) {
      throw new IllegalArgumentException("route prefix " + checked + " does not end in /, so it would also match " + checked + "beta");
    }
    return new BrokeredRoute(checkedMethod(method), checked, true, false);
  }

  /**
   * The same route, which also admits a request with a query, handed to the hook raw. An empty
   * {@code ?} counts as a query.
   *
   * @return the route that admits a query
   */
  public BrokeredRoute withQuery() {
    return new BrokeredRoute(method, path, prefix, true);
  }

  /**
   * The method this route matches.
   *
   * @return the method
   */
  public String method() {
    return method;
  }

  /**
   * The raw path this route matches, or the prefix it matches.
   *
   * @return the path
   */
  public String path() {
    return path;
  }

  /**
   * Whether this route matches every path that starts with {@link #path()}.
   *
   * @return true for a prefix route
   */
  public boolean isPrefix() {
    return prefix;
  }

  /**
   * Whether this route admits a request with a query.
   *
   * @return true when a query is admitted
   */
  public boolean admitsQuery() {
    return query;
  }

  private static String checkedMethod(String method) {
    Preconditions.nonNull(method, "method");
    if (!HttpToken.is(method)) {
      throw new IllegalArgumentException("route method " + method + " is not a token");
    }
    String upper = method.toUpperCase(Locale.ROOT);
    if (ECHOING.contains(upper)) {
      throw new IllegalArgumentException("route method " + method + " echoes the request");
    }
    if (TUNNEL.equals(upper)) {
      throw new IllegalArgumentException("route method " + method + " opens a tunnel");
    }
    return method;
  }

  private static String checkedPath(String path) {
    Preconditions.nonNull(path, "path");
    if (!path.startsWith("/")) {
      throw new IllegalArgumentException("route path " + path + " does not start with /");
    }
    for (int index = 0; index < path.length(); index++) {
      char character = path.charAt(index);
      if (!plain(character)) {
        throw new IllegalArgumentException("route path " + path + " holds " + named(character) + ", outside the plain path grammar");
      }
    }
    if (path.contains("//")) {
      throw new IllegalArgumentException("route path " + path + " holds an empty segment");
    }
    for (String segment : path.split("/")) {
      if (!segment.isEmpty() && segment.chars()
          .allMatch(character -> character == '.')) {
        throw new IllegalArgumentException("route path " + path + " holds a dot segment");
      }
    }
    return path;
  }

  private static boolean plain(char character) {
    return character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
        || PLAIN_PUNCTUATION.indexOf(character) >= 0;
  }

  private static String named(char character) {
    return character >= FIRST_VISIBLE && character <= LAST_VISIBLE ? String.valueOf(character)
        : String.format(Locale.ROOT, "U+%04X", (int) character);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof BrokeredRoute route && method.equals(route.method) && path.equals(route.path) && prefix == route.prefix
        && query == route.query;
  }

  @Override
  public int hashCode() {
    return Objects.hash(method, path, prefix, query);
  }

  @Override
  public String toString() {
    return method + " " + path + (prefix ? "*" : "") + (query ? "?*" : "");
  }
}
