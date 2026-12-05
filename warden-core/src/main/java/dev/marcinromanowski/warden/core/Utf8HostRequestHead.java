package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class Utf8HostRequestHead {

  private static final Pattern ABSOLUTE_FORM = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*://");
  private static final Pattern PORT = Pattern.compile(":[0-9]*");
  private static final Pattern LINES = Pattern.compile("(?<=\n)");
  private static final Pattern ESCAPED_NON_ASCII = Pattern.compile("%[89a-fA-F][0-9a-fA-F]");
  private static final String CONNECT = "CONNECT";
  private static final String HOST_FIELD = "host";
  private static final String AUTHORITY_ENDS = "/?#";
  private static final String TARGET = "the request target";
  private static final String HOST_HEADER = "the Host header";

  private Utf8HostRequestHead() {
  }

  static byte[] read(byte[] head, Consumer<String> unreadable) {
    String text = new String(head, StandardCharsets.ISO_8859_1);
    if (isAscii(text) && !ESCAPED_NON_ASCII.matcher(text)
        .find()) {
      return head;
    }
    String[] lines = LINES.split(text);
    StringBuilder read = new StringBuilder();
    for (int index = 0; index < lines.length; index++) {
      read.append(line(lines[index], index == 0, unreadable));
    }
    return read.toString()
        .getBytes(StandardCharsets.ISO_8859_1);
  }

  static String line(String line, boolean requestLine, Consumer<String> unreadable) {
    return requestLine ? requestLine(line, line.split(" ", 2)[0], unreadable) : field(line, unreadable);
  }

  private static String requestLine(String line, String method, Consumer<String> unreadable) {
    int targetStart = line.indexOf(' ') + 1;
    int targetEnd = line.indexOf(' ', targetStart);
    if (targetEnd < 0) {
      return line;
    }
    boolean connect = CONNECT.equals(method);
    Matcher scheme = ABSOLUTE_FORM.matcher(line)
        .region(targetStart, targetEnd);
    if (!connect && !scheme.lookingAt()) {
      return line;
    }
    int authorityStart = connect ? targetStart : scheme.end();
    int authorityEnd = connect ? targetEnd : authorityEnd(line, authorityStart, targetEnd);
    return line.substring(0, authorityStart)
        + authority(line.substring(authorityStart, authorityEnd), TARGET, unreadable)
        + line.substring(authorityEnd);
  }

  private static int authorityEnd(String line, int authorityStart, int targetEnd) {
    for (int index = authorityStart; index < targetEnd; index++) {
      if (AUTHORITY_ENDS.indexOf(line.charAt(index)) >= 0) {
        return index;
      }
    }
    return targetEnd;
  }

  private static String field(String line, Consumer<String> unreadable) {
    int colon = line.indexOf(':');
    if (colon < 0 || !line.substring(0, colon)
        .equalsIgnoreCase(HOST_FIELD)) {
      return line;
    }
    int valueStart = colon + 1;
    while (valueStart < line.length() && isWhitespace(line.charAt(valueStart))) {
      valueStart++;
    }
    int valueEnd = line.length();
    while (valueEnd > valueStart && isWhitespace(line.charAt(valueEnd - 1))) {
      valueEnd--;
    }
    return line.substring(0, valueStart)
        + authority(line.substring(valueStart, valueEnd), HOST_HEADER, unreadable)
        + line.substring(valueEnd);
  }

  static boolean readsUnchanged(String authority) {
    return isAscii(authority) && !ESCAPED_NON_ASCII.matcher(authority)
        .find();
  }

  private static String authority(String authority, String place, Consumer<String> unreadable) {
    if (readsUnchanged(authority)) {
      return authority;
    }
    int colon = authority.lastIndexOf(':');
    boolean ported = colon >= 0 && PORT.matcher(authority)
        .region(colon, authority.length())
        .matches();
    String host = ported ? authority.substring(0, colon) : authority;
    String port = ported ? authority.substring(colon) : "";
    try {
      String spelling = StandardCharsets.UTF_8.newDecoder()
          .decode(ByteBuffer.wrap(unescapedBytes(host)))
          .toString();
      return CanonicalHost.of(spelling)
          .uriHost() + port;
    } catch (CharacterCodingException notUtf8) {
      unreadable.accept(place + " is no valid UTF-8");
    } catch (IllegalArgumentException noHost) {
      unreadable.accept(place + " names no host warden can read");
    }
    return authority;
  }

  private static byte[] unescapedBytes(String host) {
    Matcher escape = ESCAPED_NON_ASCII.matcher(host);
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    int copied = 0;
    while (escape.find()) {
      bytes.writeBytes(host.substring(copied, escape.start())
          .getBytes(StandardCharsets.ISO_8859_1));
      bytes.write(Integer.parseInt(escape.group()
          .substring(1), 16));
      copied = escape.end();
    }
    bytes.writeBytes(host.substring(copied)
        .getBytes(StandardCharsets.ISO_8859_1));
    return bytes.toByteArray();
  }

  private static boolean isWhitespace(char character) {
    return character == ' ' || character == '\t' || character == '\r' || character == '\n';
  }

  private static boolean isAscii(String text) {
    return text.chars()
        .allMatch(character -> character < 0x80);
  }
}
