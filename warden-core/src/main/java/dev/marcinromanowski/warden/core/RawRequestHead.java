package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

record RawRequestHead(String method, String target, Optional<String> unreadable, long ordinal) {

  static final String NO_TARGET = "<no target>";

  private static final String CONNECT = "CONNECT";
  private static final int LINE_FEED = '\n';
  private static final int SPACE = ' ';
  private static final int QUERY = '?';
  private static final int FRAGMENT = '#';
  private static final int ASCII_END = 0x80;
  private static final int LONGEST_SEQUENCE = 4;
  private static final int METHOD_BYTES = LONGEST_SEQUENCE * DiagnosticsTarget.MAXIMUM_METHOD_LENGTH;
  private static final int TARGET_BYTES = LONGEST_SEQUENCE * DiagnosticsTarget.MAXIMUM_LENGTH;

  static RawRequestHead read(byte[] head, Optional<String> unreadable, long ordinal) {
    int lineEnd = indexOf(head, LINE_FEED, 0, head.length);
    int end = lineEnd < 0 ? head.length : lineEnd;
    int methodEnd = indexOf(head, SPACE, 0, end);
    if (methodEnd < 0) {
      return new RawRequestHead(spelled(head, 0, capped(0, end, METHOD_BYTES)), "", unreadable, ordinal);
    }
    int targetStart = methodEnd + 1;
    while (targetStart < end && head[targetStart] == SPACE) {
      targetStart++;
    }
    int spaceAfter = indexOf(head, SPACE, targetStart, end);
    int targetEnd = queryStart(head, targetStart, spaceAfter < 0 ? end : spaceAfter);
    return new RawRequestHead(
        spelled(head, 0, capped(0, methodEnd, METHOD_BYTES)),
        spelled(head, targetStart, capped(targetStart, targetEnd, TARGET_BYTES)),
        unreadable,
        ordinal
    );
  }

  private static int capped(int from, int to, int most) {
    return Math.min(to, from + most);
  }

  boolean namesaTarget() {
    return !target.isEmpty();
  }

  String subject() {
    String spelledMethod = CONNECT.equals(method) ? CONNECT : method.isEmpty() ? "HTTP" : "HTTP " + DiagnosticsTarget.boundedMethod(method);
    return spelledMethod + " " + (target.isEmpty() ? NO_TARGET : DiagnosticsTarget.boundedTarget(target));
  }

  private static int queryStart(byte[] bytes, int from, int to) {
    for (int index = from; index < to; index++) {
      if (bytes[index] == QUERY || bytes[index] == FRAGMENT) {
        return index;
      }
    }
    return to;
  }

  private static int indexOf(byte[] bytes, int wanted, int from, int to) {
    for (int index = from; index < to; index++) {
      if (bytes[index] == wanted) {
        return index;
      }
    }
    return -1;
  }

  private static String spelled(byte[] bytes, int from, int to) {
    List<Integer> read = new ArrayList<>();
    int index = from;
    while (index < to) {
      int lead = Byte.toUnsignedInt(bytes[index]);
      int length = lead < ASCII_END ? 1 : sequenceLength(bytes, index, to);
      if (length == 0) {
        read.add(-lead);
        index++;
      } else {
        read.add(new String(bytes, index, length, StandardCharsets.UTF_8)
            .codePointAt(0));
        index += length;
      }
    }
    while (!read.isEmpty() && read.getLast() >= 0 && Character.isWhitespace(read.getLast())) {
      read.removeLast();
    }
    StringBuilder spelled = new StringBuilder();
    read.forEach(unit -> spelled.append(unit < 0 ? String.format("\\x%02x", -unit) : DiagnosticsTarget.escaped(unit)));
    return spelled.toString();
  }

  private static int sequenceLength(byte[] bytes, int index, int to) {
    CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder();
    for (int length = 2; length <= LONGEST_SEQUENCE && index + length <= to; length++) {
      try {
        decoder.reset()
            .decode(ByteBuffer.wrap(bytes, index, length));
        return length;
      } catch (CharacterCodingException notYet) {
        continue;
      }
    }
    return 0;
  }
}
