package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.http.QuotedCSV;

final class Utf8HostRequestStream {

  private static final int MAXIMUM_LINE = 8192;
  private static final Pattern CHUNK_SIZE = Pattern.compile("([0-9A-Fa-f]{1,15})[ \t]*(;[^\r\n]*)?\r?\n");
  private static final Pattern CONTENT_LENGTH = Pattern.compile("[0-9]{1,18}");
  private static final Pattern LINE_END = Pattern.compile("\r?\n");
  private static final Pattern LIST = Pattern.compile(",");
  private static final String CHUNKED = "chunked";
  private static final int KEPT_HEADS = 64;

  private final int maximumHead;
  private final HttpCompliance compliance;
  private final Function<byte[], Optional<SentTarget>> targets;
  private final HeldBytes held = new HeldBytes();
  private final NavigableMap<Long, RawRequestHead> kept = new ConcurrentSkipListMap<>();
  private final NavigableMap<Long, SentTarget> unsighted = new ConcurrentSkipListMap<>();
  private long heads;
  private Utf8HostStreamState state = Utf8HostStreamState.HEAD;
  private long remaining;
  private HeadOpening opening;

  Utf8HostRequestStream(int maximumHead, HttpCompliance compliance) {
    this(maximumHead, compliance, sentTargets(maximumHead, Preconditions.nonNull(compliance, "compliance")));
  }

  Utf8HostRequestStream(int maximumHead, HttpCompliance compliance, Function<byte[], Optional<SentTarget>> targets) {
    this.maximumHead = maximumHead;
    this.compliance = Preconditions.nonNull(compliance, "compliance");
    this.targets = Preconditions.nonNull(targets, "targets");
  }

  private static Function<byte[], Optional<SentTarget>> sentTargets(int maximumHead, HttpCompliance compliance) {
    return head -> SentTarget.of(head, maximumHead, compliance);
  }

  Optional<RawRequestHead> head(long number) {
    return Optional.ofNullable(kept.get(number));
  }

  Optional<SentTarget> sighted(long number) {
    Optional<SentTarget> sent = Optional.ofNullable(unsighted.get(number));
    unsighted.headMap(number, true)
        .clear();
    return sent;
  }

  byte[] accept(byte[] input) {
    ByteArrayOutputStream released = new ByteArrayOutputStream();
    int index = 0;
    while (index < input.length) {
      index = switch (state) {
        case PASSTHROUGH -> passedThrough(input, index, released);
        case BODY, CHUNK_DATA -> counted(input, index, released);
        default -> lined(input, index, released);
      };
    }
    handOnaHeadJettyRefuses(released);
    return released.toByteArray();
  }

  private void handOnaHeadJettyRefuses(ByteArrayOutputStream released) {
    if (state != Utf8HostStreamState.HEAD || held.size() == 0) {
      return;
    }
    if (opening == null) {
      opening = new HeadOpening(maximumHead, compliance);
    }
    if (opening.refuses(held.bytes(), held.size())) {
      handOn(released);
    }
  }

  private void handOn(ByteArrayOutputStream released) {
    byte[] raw = held.toByteArray();
    byte[] received = opening.received(held.bytes(), held.size());
    heads++;
    if (endsaLine(raw)) {
      Optional<String> unreadable = opening.unreadable();
      readable(() -> keep(spelled(raw, unreadable), targets.apply(received)));
    }
    forgetHeld();
    state = Utf8HostStreamState.PASSTHROUGH;
    released.writeBytes(received);
  }

  private static int passedThrough(byte[] input, int index, ByteArrayOutputStream released) {
    released.write(input, index, input.length - index);
    return input.length;
  }

  private int counted(byte[] input, int index, ByteArrayOutputStream released) {
    int taken = (int) Math.min(remaining, input.length - index);
    released.write(input, index, taken);
    remaining -= taken;
    if (remaining == 0 && state == Utf8HostStreamState.BODY) {
      endBody();
    } else if (remaining == 0) {
      state = Utf8HostStreamState.CHUNK_DATA_END;
    }
    return index + taken;
  }

  private int lined(byte[] input, int index, ByteArrayOutputStream released) {
    byte next = input[index];
    held.write(next);
    if (next == '\n') {
      lineEnded(released);
    } else if (held.size() > (state == Utf8HostStreamState.HEAD ? maximumHead : MAXIMUM_LINE)) {
      overflowed(released);
    }
    return index + 1;
  }

  private void overflowed(ByteArrayOutputStream released) {
    if (state == Utf8HostStreamState.HEAD) {
      byte[] head = held.toByteArray();
      heads++;
      readable(() -> keep(spelled(head, Optional.empty()), targets.apply(head)));
      state = Utf8HostStreamState.PASSTHROUGH;
    } else {
      lostTheCount();
    }
    release(released);
  }

  byte[] end() {
    byte[] rest = held.toByteArray();
    forgetHeld();
    if (state == Utf8HostStreamState.HEAD) {
      endedInside(rest);
    }
    return rest;
  }

  private void endedInside(byte[] partial) {
    heads++;
    readable(() -> targets.apply(partial)
        .ifPresent(target -> keep(spelled(partial, Optional.empty()), Optional.of(target))));
  }

  private void lineEnded(ByteArrayOutputStream released) {
    String text = held.toString(StandardCharsets.ISO_8859_1);
    switch (state) {
      case HEAD -> headLineEnded(released, text);
      case CHUNK_SIZE -> {
        release(released);
        Matcher size = CHUNK_SIZE.matcher(text);
        if (!size.matches()) {
          lostTheCount();
          return;
        }
        remaining = Long.parseLong(size.group(1), 16);
        state = remaining == 0 ? Utf8HostStreamState.TRAILER : Utf8HostStreamState.CHUNK_DATA;
      }
      case CHUNK_DATA_END -> {
        release(released);
        if (isEmptyLine(text)) {
          state = Utf8HostStreamState.CHUNK_SIZE;
        } else {
          lostTheCount();
        }
      }
      default -> {
        release(released);
        if (isEmptyLine(text)) {
          endBody();
        } else {
          state = Utf8HostStreamState.TRAILER;
        }
      }
    }
  }

  private void headLineEnded(ByteArrayOutputStream released, String head) {
    if (isEmptyLine(head)) {
      release(released);
      return;
    }
    if (!head.endsWith("\n\n") && !head.endsWith("\n\r\n")) {
      return;
    }
    byte[] raw = held.toByteArray();
    forgetHeld();
    heads++;
    if (!readable(() -> read(raw, head, released))) {
      released.writeBytes(raw);
    }
  }

  private void read(byte[] raw, String head, ByteArrayOutputStream released) {
    List<String> unreadable = new ArrayList<>();
    byte[] read = Utf8HostRequestHead.read(raw, unreadable::add);
    RawRequestHead spelled = spelled(raw, unreadable.isEmpty() ? Optional.empty() : readBeforeJettyRefuses(raw));
    Optional<SentTarget> sent = targets.apply(read);
    Optional<Utf8HostStreamState> next = sent.filter(target -> !target.connect())
        .isPresent() ? framing(head) : Optional.of(Utf8HostStreamState.PASSTHROUGH);
    keep(spelled, sent);
    released.writeBytes(read);
    next.ifPresentOrElse(counted -> state = counted, this::lostTheCount);
    if (state == Utf8HostStreamState.BODY && remaining == 0) {
      endBody();
    }
  }

  private RawRequestHead spelled(byte[] raw, Optional<String> unreadable) {
    return startsNoHead(raw) ? new RawRequestHead("", "", unreadable, heads) : RawRequestHead.read(raw, unreadable, heads);
  }

  private boolean startsNoHead(byte[] raw) {
    if (raw.length == 0) {
      return false;
    }
    byte first = raw[0];
    boolean letter = first >= 'A' && first <= 'Z' || first >= 'a' && first <= 'z';
    if (letter) {
      return false;
    }
    HeadOpening firstByte = new HeadOpening(maximumHead, compliance);
    return firstByte.refuses(raw, 1);
  }

  private Optional<String> readBeforeJettyRefuses(byte[] raw) {
    HeadOpening reading = new HeadOpening(maximumHead, compliance);
    reading.refuses(raw, raw.length);
    return reading.unreadable();
  }

  private void endBody() {
    state = Utf8HostStreamState.HEAD;
  }

  private boolean readable(Runnable reading) {
    try {
      reading.run();
      return true;
    } catch (RuntimeException unreadable) {
      keep(new RawRequestHead("", "", Optional.of(RefusalReason.HEAD_UNREAD), heads), Optional.empty());
      state = Utf8HostStreamState.PASSTHROUGH;
      return false;
    }
  }

  private void lostTheCount() {
    state = Utf8HostStreamState.PASSTHROUGH;
  }

  private void keep(RawRequestHead head, Optional<SentTarget> sent) {
    long number = head.ordinal();
    kept.put(number, head);
    sent.ifPresent(target -> unsighted.put(number, target));
    while (kept.size() > KEPT_HEADS) {
      kept.pollFirstEntry();
    }
  }

  private Optional<Utf8HostStreamState> framing(String head) {
    String[] lines = LINE_END.split(head);
    List<String> lengths = new ArrayList<>();
    List<String> codings = new ArrayList<>();
    boolean coded = false;
    for (int index = 1; index < lines.length; index++) {
      int colon = lines[index].indexOf(':');
      String name = colon < 0 ? "" : lines[index].substring(0, colon)
          .toLowerCase(Locale.ROOT);
      String value = colon < 0 ? "" : lines[index].substring(colon + 1);
      if (name.equals("content-length")) {
        Arrays.stream(LIST.split(value, -1))
            .map(String::strip)
            .forEach(lengths::add);
      } else if (name.equals("transfer-encoding")) {
        coded = true;
        try {
          codings.addAll(new QuotedCSV(value)
              .getValues());
        } catch (IllegalArgumentException refusedByJetty) {
          return Optional.empty();
        }
      }
    }
    if (coded) {
      return lengths.isEmpty() && !codings.isEmpty() && codings.getLast()
          .equalsIgnoreCase(CHUNKED) ? Optional.of(Utf8HostStreamState.CHUNK_SIZE) : Optional.empty();
    }
    if (lengths.isEmpty()) {
      return Optional.of(Utf8HostStreamState.HEAD);
    }
    if (lengths.stream()
        .distinct()
        .count() != 1 || !CONTENT_LENGTH.matcher(lengths.getFirst())
        .matches()) {
      return Optional.empty();
    }
    remaining = Long.parseLong(lengths.getFirst());
    return Optional.of(Utf8HostStreamState.BODY);
  }

  private void release(ByteArrayOutputStream released) {
    released.writeBytes(held.toByteArray());
    forgetHeld();
  }

  private void forgetHeld() {
    held.reset();
    opening = null;
  }

  private static boolean endsaLine(byte[] bytes) {
    for (byte each : bytes) {
      if (each == '\n') {
        return true;
      }
    }
    return false;
  }

  private static boolean isEmptyLine(String line) {
    return line.equals("\n") || line.equals("\r\n");
  }
}
