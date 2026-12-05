package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.http.HttpException;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.http.HttpParser;
import org.eclipse.jetty.http.HttpVersion;

final class HeadOpening implements HttpParser.RequestHandler {

  private static final String CONNECT = "CONNECT";
  private static final String HOST_FIELD = "host";
  private static final String SCHEME_CHARACTERS = "+-.";
  private static final String AUTHORITY_ENDS = "/?#";

  private final HttpParser parser;
  private int scanned;
  private int lineStart;
  private int fed;
  private int heldFrom = -1;
  private HeadOpeningPart part = HeadOpeningPart.METHOD;
  private int targetStart;
  private boolean connect;
  private int readTo;
  private String lineRead = "";
  private boolean refused;
  private Optional<String> unreadable = Optional.empty();

  HeadOpening(int maximumHead, HttpCompliance compliance) {
    parser = new HttpParser(this, maximumHead, compliance);
  }

  boolean refuses(byte[] held, int size) {
    while (!refused && scanned < size) {
      byte next = held[scanned];
      scanned++;
      if (next == '\n') {
        lineEnded(held);
      } else if (heldFrom < 0) {
        heldFrom = changeableFrom(held, next);
      } else if (part == HeadOpeningPart.AUTHORITY || part == HeadOpeningPart.REWRITTEN_TARGET) {
        heldTarget(held, next);
      }
    }
    if (!refused) {
      feed(held, heldFrom < 0 ? size : heldFrom);
    }
    return refused;
  }

  Optional<String> unreadable() {
    return unreadable;
  }

  byte[] received(byte[] held, int size) {
    ByteArrayOutputStream received = new ByteArrayOutputStream(size);
    received.writeBytes(Utf8HostRequestHead.read(Arrays.copyOf(held, lineStart), unreadable -> {
    }));
    int unread = lineStart;
    if (readTo > lineStart) {
      received.writeBytes(lineRead.getBytes(StandardCharsets.ISO_8859_1));
      unread = readTo;
    }
    received.write(held, unread, size - unread);
    return received.toByteArray();
  }

  private void lineEnded(byte[] held) {
    int changeable = heldFrom;
    if (changeable < 0) {
      nextLine();
      return;
    }
    feed(held, changeable);
    if (!refused) {
      readLine(held, changeable);
    }
  }

  private void readLine(byte[] held, int changeable) {
    int start = lineStart;
    String line = new String(held, start, scanned - start, StandardCharsets.ISO_8859_1);
    String read = Utf8HostRequestHead.line(line, start == 0, reason -> unreadable = unreadable.or(() -> Optional.of(reason)));
    nextLine();
    fed = scanned;
    parser.parseNext(ByteBuffer.wrap(read.substring(changeable - start)
        .getBytes(StandardCharsets.ISO_8859_1)));
  }

  private void nextLine() {
    lineStart = scanned;
    heldFrom = -1;
    part = HeadOpeningPart.NAME;
  }

  private int changeableFrom(byte[] held, byte next) {
    return switch (part) {
      case METHOD -> afterMethod(held, next);
      case SCHEME -> scheme(next);
      case SCHEME_COLON -> slash(next, HeadOpeningPart.SCHEME_SLASH);
      case SCHEME_SLASH -> next == '/' ? authority() : opened();
      case NAME -> next == ':' ? afterName(held) : -1;
      case AUTHORITY, REWRITTEN_TARGET, OPEN -> -1;
    };
  }

  private int afterMethod(byte[] held, byte next) {
    if (next != ' ') {
      return -1;
    }
    if (CONNECT.equals(new String(held, lineStart, scanned - 1 - lineStart, StandardCharsets.ISO_8859_1))) {
      connect = true;
      return authority();
    }
    part = HeadOpeningPart.SCHEME;
    targetStart = scanned;
    return -1;
  }

  private int scheme(byte next) {
    boolean first = scanned - 1 == targetStart;
    boolean letter = next >= 'a' && next <= 'z' || next >= 'A' && next <= 'Z';
    boolean schemeCharacter = next >= '0' && next <= '9' || SCHEME_CHARACTERS.indexOf(next) >= 0;
    if (letter || !first && schemeCharacter) {
      return -1;
    }
    return !first && next == ':' ? following(HeadOpeningPart.SCHEME_COLON) : opened();
  }

  private int slash(byte next, HeadOpeningPart following) {
    return next == '/' ? following(following) : opened();
  }

  private int following(HeadOpeningPart following) {
    part = following;
    return -1;
  }

  private int afterName(byte[] held) {
    part = HeadOpeningPart.OPEN;
    return HOST_FIELD.equalsIgnoreCase(new String(held, lineStart, scanned - 1 - lineStart, StandardCharsets.ISO_8859_1)) ? scanned : -1;
  }

  private int opened() {
    return following(HeadOpeningPart.OPEN);
  }

  private int authority() {
    part = HeadOpeningPart.AUTHORITY;
    return scanned;
  }

  private void heldTarget(byte[] held, byte next) {
    boolean targetEnds = next == ' ';
    if (part == HeadOpeningPart.AUTHORITY && (targetEnds || !connect && AUTHORITY_ENDS.indexOf(next) >= 0)) {
      authorityEnded(held);
    }
    if (part == HeadOpeningPart.REWRITTEN_TARGET && targetEnds) {
      readTarget(held);
    }
  }

  private void authorityEnded(byte[] held) {
    boolean unchanged = Utf8HostRequestHead.readsUnchanged(new String(held, heldFrom, scanned - 1 - heldFrom, StandardCharsets.ISO_8859_1));
    heldFrom = unchanged ? -1 : heldFrom;
    part = unchanged ? HeadOpeningPart.OPEN : HeadOpeningPart.REWRITTEN_TARGET;
  }

  private void readTarget(byte[] held) {
    int changeable = heldFrom;
    feed(held, changeable);
    if (refused) {
      return;
    }
    String line = new String(held, lineStart, scanned - lineStart, StandardCharsets.ISO_8859_1);
    lineRead = Utf8HostRequestHead.line(line, true, reason -> unreadable = unreadable.or(() -> Optional.of(reason)));
    readTo = scanned;
    heldFrom = -1;
    part = HeadOpeningPart.OPEN;
    fed = scanned;
    parser.parseNext(ByteBuffer.wrap(lineRead.substring(changeable - lineStart)
        .getBytes(StandardCharsets.ISO_8859_1)));
  }

  private void feed(byte[] held, int to) {
    if (to > fed) {
      int from = fed;
      fed = to;
      parser.parseNext(ByteBuffer.wrap(held, from, to - from));
    }
  }

  @Override
  public void badMessage(HttpException failure) {
    refused = true;
  }

  @Override
  public void startRequest(String method, String uri, HttpVersion version) {
  }

  @Override
  public void parsedHeader(HttpField field) {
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
  public void earlyEOF() {
  }
}
