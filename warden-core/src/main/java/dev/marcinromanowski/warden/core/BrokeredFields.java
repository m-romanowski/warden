package dev.marcinromanowski.warden.core;

import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpHeader;

final class BrokeredFields {

  private static final Set<String> HOP_BY_HOP = Set.of(
      "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"
  );
  private static final Set<String> REQUEST_DROPPED = Set.of("host", "content-length", "expect");
  private static final Set<String> RESPONSE_FRAMING = Set.of("content-length");
  private static final Set<String> RESPONSE_STRIPPED =
      Set.of("set-cookie", "set-cookie2", "authentication-info", "proxy-authentication-info");
  private static final String PROXY_FIELDS = "proxy-";
  private static final String UPGRADE = "upgrade";
  private static final int LATIN_1_END = 0xff;

  private BrokeredFields() {
  }

  static HttpHeaders request(HttpFields fields) {
    Set<String> named = connectionNamed(fields);
    Map<String, String> spelled = new LinkedHashMap<>();
    Map<String, List<String>> merged = new LinkedHashMap<>();
    for (HttpField field : fields) {
      String lower = field.getLowerCaseName();
      if (HOP_BY_HOP.contains(lower) || REQUEST_DROPPED.contains(lower) || lower.startsWith(PROXY_FIELDS) || named.contains(lower)) {
        continue;
      }
      String name = spelled.computeIfAbsent(lower, first -> field.getName());
      merged.computeIfAbsent(name, first -> new ArrayList<>())
          .add(field.getValue() == null ? "" : field.getValue());
    }
    return HttpHeaders.of(merged, (name, value) -> true);
  }

  static boolean upgrades(HttpFields fields) {
    return fields.contains(HttpHeader.UPGRADE) || connectionNamed(fields)
        .contains(UPGRADE);
  }

  static boolean unsendable(HttpHeaders headers) {
    return headers.map()
        .values()
        .stream()
        .flatMap(List::stream)
        .anyMatch(BrokeredFields::unsendable);
  }

  private static boolean unsendable(String value) {
    return value.chars()
        .anyMatch(character -> character != '\t' && Character.isISOControl(character) || character > LATIN_1_END);
  }

  static void respond(HttpHeaders answered, Set<String> kept, HttpFields.Mutable written) {
    Set<String> named = answered.allValues(HttpHeader.CONNECTION.asString())
        .stream()
        .flatMap(BrokeredFields::tokens)
        .collect(Collectors.toCollection(HashSet::new));
    answered.map()
        .forEach((name, values) -> {
          String lower = name.toLowerCase(Locale.ROOT);
          boolean dropped = HOP_BY_HOP.contains(lower) || RESPONSE_FRAMING.contains(lower) || named.contains(lower)
              || RESPONSE_STRIPPED.contains(lower) && !kept.contains(lower);
          if (!dropped) {
            values.forEach(value -> written.add(name, value));
          }
        });
  }

  private static Set<String> connectionNamed(HttpFields fields) {
    return fields.getValuesList(HttpHeader.CONNECTION)
        .stream()
        .flatMap(BrokeredFields::tokens)
        .collect(Collectors.toCollection(HashSet::new));
  }

  private static Stream<String> tokens(String value) {
    return Arrays.stream(value.split(","))
        .map(String::trim)
        .filter(token -> !token.isEmpty())
        .map(token -> token.toLowerCase(Locale.ROOT));
  }
}
