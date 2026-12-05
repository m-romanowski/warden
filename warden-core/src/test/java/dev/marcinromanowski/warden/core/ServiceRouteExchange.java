package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.OptionalLong;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class ServiceRouteExchange {

  static final int HEAD_LIMIT = 64 * 1024;
  private static final byte[] REPLY = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] CONTINUE = "HTTP/1.1 100 Continue\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
  private static final Pattern CONTENT_LENGTH = Pattern.compile("(?im)^content-length:\\s*(\\d{1,18})\\s*$");
  private static final Pattern CHUNKED = Pattern.compile("(?im)^transfer-encoding:.*chunked");
  private static final Pattern EXPECTS_CONTINUE = Pattern.compile("(?im)^expect:\\s*100-continue\\s*$");
  private static final int HEAD_END_BYTES = '\r' << 24 | '\n' << 16 | '\r' << 8 | '\n';
  private static final String LINE_END = "\r\n";

  private final Consumer<byte[]> answer;
  private final ByteArrayOutputStream head = new ByteArrayOutputStream();
  private final StringBuilder line = new StringBuilder();
  private ExchangeState state = ExchangeState.HEAD;
  private int headTail;
  private long remaining;
  private boolean continueWanted;

  ServiceRouteExchange(Consumer<byte[]> answer) {
    this.answer = answer;
  }

  ExchangeState state() {
    return state;
  }

  void received(byte[] buffer, int length) {
    for (int at = 0; at < length; at++) {
      take(buffer[at]);
    }
    if (continueWanted) {
      continueWanted = false;
      answer.accept(CONTINUE);
    }
  }

  private void take(byte next) {
    switch (state) {
      case HEAD -> takeHead(next);
      case BODY -> {
        remaining--;
        if (remaining == 0) {
          answered();
        }
      }
      case CHUNK_SIZE -> takeChunkSize(next);
      case CHUNK_DATA -> {
        remaining--;
        if (remaining == 0) {
          state = ExchangeState.CHUNK_DATA_END;
        }
      }
      case CHUNK_DATA_END -> takeChunkDataEnd(next);
      case TRAILER -> takeTrailer(next);
      default -> {
        return;
      }
    }
  }

  private void takeHead(byte next) {
    head.write(next);
    headTail = headTail << 8 | next & 0xff;
    if (head.size() > HEAD_LIMIT) {
      state = ExchangeState.IGNORED;
      return;
    }
    if (headTail != HEAD_END_BYTES) {
      return;
    }
    String text = head.toString(StandardCharsets.ISO_8859_1);
    head.reset();
    headTail = 0;
    Matcher length = CONTENT_LENGTH.matcher(text);
    if (CHUNKED.matcher(text)
        .find()) {
      state = ExchangeState.CHUNK_SIZE;
    } else {
      remaining = length.find() ? Long.parseLong(length.group(1)) : 0;
      state = ExchangeState.BODY;
    }
    if (remaining == 0 && state == ExchangeState.BODY) {
      answered();
    } else {
      continueWanted = EXPECTS_CONTINUE.matcher(text)
          .find();
    }
  }

  private void takeChunkSize(byte next) {
    if (!lineTaken(next)) {
      return;
    }
    String size = line.substring(0, line.length() - LINE_END.length());
    line.setLength(0);
    OptionalLong taken = ChunkLine.sizeOf(size);
    if (taken.isEmpty()) {
      state = ExchangeState.IGNORED;
      return;
    }
    remaining = taken.getAsLong();
    state = remaining == 0 ? ExchangeState.TRAILER : ExchangeState.CHUNK_DATA;
  }

  private void takeChunkDataEnd(byte next) {
    line.append((char) (next & 0xff));
    if (line.length() < LINE_END.length()) {
      return;
    }
    state = line.toString()
        .equals(LINE_END) ? ExchangeState.CHUNK_SIZE : ExchangeState.IGNORED;
    line.setLength(0);
  }

  private void takeTrailer(byte next) {
    if (!lineTaken(next)) {
      return;
    }
    String field = line.substring(0, line.length() - LINE_END.length());
    line.setLength(0);
    if (field.isEmpty()) {
      answered();
    } else if (!ChunkLine.isTrailerField(field)) {
      state = ExchangeState.IGNORED;
    }
  }

  private boolean lineTaken(byte next) {
    line.append((char) (next & 0xff));
    if (next == '\n' && (line.length() < LINE_END.length() || line.charAt(line.length() - 2) != '\r')) {
      state = ExchangeState.IGNORED;
      return false;
    }
    if (line.length() > HEAD_LIMIT) {
      state = ExchangeState.IGNORED;
      return false;
    }
    return line.length() >= LINE_END.length() && line.charAt(line.length() - 2) == '\r' && line.charAt(line.length() - 1) == '\n';
  }

  private void answered() {
    answer.accept(REPLY);
    state = ExchangeState.HEAD;
    remaining = 0;
    continueWanted = false;
  }
}
