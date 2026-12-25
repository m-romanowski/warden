package dev.marcinromanowski.warden.core;

import com.ibm.icu.lang.UCharacter;
import com.ibm.icu.lang.UProperty;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.List;
import java.util.Optional;

record BrokeredPath(String path, Optional<String> query) {

  private static final String PLAIN_PUNCTUATION = "-._~!$&'()*+,=:@/";
  private static final String ESCAPE_REFUSED = "%./;?#\\";
  private static final String SEGMENT_REFUSED = "/\\?#;%";
  private static final String HEX = "0123456789abcdefABCDEF";
  private static final int FIRST_VISIBLE = 0x21;
  private static final int LAST_VISIBLE = 0x7e;
  private static final int ASCII_END = 0x80;
  private static final int RADIX = 16;

  static Optional<BrokeredPath> of(SentTarget sent) {
    String target = sent.target();
    if (target.indexOf('#') >= 0) {
      return Optional.empty();
    }
    int start = sent.authority()
        .map(authority -> target.indexOf("//") + 2 + authority.length())
        .orElse(0);
    String rest = target.substring(start);
    int queryAt = rest.indexOf('?');
    String path = queryAt < 0 ? rest : rest.substring(0, queryAt);
    Optional<String> query = queryAt < 0 ? Optional.empty() : Optional.of(rest.substring(queryAt + 1));
    return inGrammar(path) ? Optional.of(new BrokeredPath(path, query)) : Optional.empty();
  }

  boolean matchedBy(List<BrokeredRoute> routes, String method) {
    return routes.stream()
        .anyMatch(route -> matches(route, method));
  }

  private boolean matches(BrokeredRoute route, String method) {
    boolean pathMatches = route.isPrefix() ? path.startsWith(route.path()) : path.equals(route.path());
    return route.method()
        .equals(method) && pathMatches && (route.admitsQuery() || query.isEmpty());
  }

  static boolean inGrammar(String path) {
    if (!path.startsWith("/") || path.contains("//")) {
      return false;
    }
    for (String segment : path.substring(1)
        .split("/", -1)) {
      Optional<String> decoded = decoded(segment);
      if (decoded.isEmpty() || refusedOnceNormalised(decoded.get(), segment.isEmpty())) {
        return false;
      }
    }
    return true;
  }

  private static boolean refusedOnceNormalised(String decoded, boolean empty) {
    String normalised = Normalizer.normalize(decoded, Normalizer.Form.NFKC);
    boolean onlyDotsAndSpaces = !empty && normalised.codePoints()
        .allMatch(character -> character == '.' || UCharacter.isUWhiteSpace(character));
    return onlyDotsAndSpaces || normalised.codePoints()
        .anyMatch(BrokeredPath::refusedInaSegment);
  }

  private static boolean refusedInaSegment(int character) {
    return SEGMENT_REFUSED.indexOf(character) >= 0 || Character.isISOControl(character)
        || UCharacter.hasBinaryProperty(character, UProperty.DEFAULT_IGNORABLE_CODE_POINT);
  }

  private static Optional<String> decoded(String segment) {
    StringBuilder decoded = new StringBuilder();
    ByteBuffer run = ByteBuffer.allocate(segment.length());
    int index = 0;
    while (index < segment.length()) {
      char character = segment.charAt(index);
      boolean escape = character == '%';
      int octet = escape ? escapedOctet(segment, index) : character;
      boolean admitted = escape ? admittedEscape(octet) : plain(character);
      if (!admitted) {
        return Optional.empty();
      }
      if (octet >= ASCII_END) {
        run.put((byte) octet);
      } else if (flushed(run, decoded)) {
        decoded.append((char) octet);
      } else {
        return Optional.empty();
      }
      index += escape ? 3 : 1;
    }
    return flushed(run, decoded) ? Optional.of(decoded.toString()) : Optional.empty();
  }

  private static int escapedOctet(String segment, int at) {
    boolean twoHexDigits = at + 2 < segment.length() && HEX.indexOf(segment.charAt(at + 1)) >= 0
        && HEX.indexOf(segment.charAt(at + 2)) >= 0;
    return twoHexDigits ? Integer.parseInt(segment.substring(at + 1, at + 3), RADIX) : -1;
  }

  private static boolean admittedEscape(int octet) {
    boolean visibleAscii = octet >= FIRST_VISIBLE && octet <= LAST_VISIBLE && ESCAPE_REFUSED.indexOf(octet) < 0;
    return visibleAscii || octet >= ASCII_END;
  }

  private static boolean flushed(ByteBuffer run, StringBuilder decoded) {
    if (run.position() == 0) {
      return true;
    }
    run.flip();
    try {
      CharBuffer scalars = StandardCharsets.UTF_8.newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(run);
      decoded.append(scalars);
      run.clear();
      return true;
    } catch (CharacterCodingException malformed) {
      return false;
    }
  }

  private static boolean plain(char character) {
    return character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
        || PLAIN_PUNCTUATION.indexOf(character) >= 0;
  }
}
