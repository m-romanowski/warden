package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.OptionalLong;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.http.MetaData;
import org.eclipse.jetty.server.HttpStream;

final class ClientExchange {

  private final long number;
  private final ClientWrites writes;
  private final ExchangeLines lines;
  private final String subject;
  private final Optional<SentTarget> sent;
  private int status;
  private HeadWrite head = HeadWrite.NONE;
  private long contentLength = -1;
  private long headLength;
  private long accepted;
  private boolean complete;
  private boolean writeFailed;
  private Throwable headRefusal;
  private int sending;
  private boolean ended;
  private ClaimedLine claimed;
  private boolean settled;
  private UntypedRequestContent upload;
  private BooleanSupplier brokeredUploadEnded;

  ClientExchange(long number, ClientWrites writes, ExchangeLines lines, String subject, Optional<SentTarget> sent) {
    this.number = number;
    this.writes = writes;
    this.lines = lines;
    this.subject = subject;
    this.sent = sent;
  }

  String subject() {
    return subject;
  }

  Optional<SentTarget> sentTarget() {
    return sent;
  }

  Optional<RawRequestHead> refusedHead() {
    return writes.head(number);
  }

  synchronized void uploads(UntypedRequestContent forwarded) {
    if (upload != null || brokeredUploadEnded != null) {
      throw new IllegalStateException("an exchange forwards one upload");
    }
    upload = Preconditions.nonNull(forwarded, "forwarded");
  }

  synchronized Optional<UntypedRequestContent> upload() {
    return Optional.ofNullable(upload);
  }

  synchronized void uploadsBrokered(BooleanSupplier ended) {
    if (upload != null || brokeredUploadEnded != null) {
      throw new IllegalStateException("an exchange forwards one upload");
    }
    brokeredUploadEnded = Preconditions.nonNull(ended, "ended");
  }

  private synchronized Optional<BooleanSupplier> brokeredUpload() {
    return Optional.ofNullable(brokeredUploadEnded);
  }

  boolean requestEnded(HttpStream stream) {
    Optional<BooleanSupplier> brokered = brokeredUpload();
    if (brokered.isPresent()) {
      return brokered.get()
          .getAsBoolean();
    }
    boolean uploadSettled = upload()
        .map(UntypedRequestContent::sent)
        .orElse(true);
    if (!uploadSettled) {
      return false;
    }
    return stream.consumeAvailable() == null;
  }

  void refused(String refusedSubject, String refusal) {
    claim(new ClaimedLine(LineClaim.REFUSED, refusedSubject, refusal));
  }

  void denied(String deniedSubject) {
    claim(new ClaimedLine(LineClaim.DENIED, deniedSubject, ""));
  }

  void failedAfterHead(String failedSubject, String words) {
    claim(new ClaimedLine(LineClaim.AFTER_HEAD, failedSubject, words));
  }

  void unanswered(String unansweredSubject, String words) {
    synchronized (this) {
      if (settled || claimed != null) {
        return;
      }
      settled = true;
    }
    lines.write(unansweredSubject + " " + RefusalReason.WITHOUT_ANSWER + " " + DiagnosticsTarget.escaped(words));
    lines.settled(this);
  }

  private void claim(ClaimedLine line) {
    synchronized (this) {
      if (settled || claimed != null) {
        return;
      }
      claimed = line;
    }
    settle();
  }

  synchronized Optional<Throwable> answersAgain() {
    Optional<Throwable> refusal = Optional.ofNullable(headRefusal);
    if (refusal.isPresent()) {
      claimed = null;
      headRefusal = null;
    }
    return refusal;
  }

  synchronized void sending(MetaData.Response response) {
    sending++;
    if (response != null) {
      status = response.getStatus();
      head = HeadWrite.SENDING;
      contentLength = response.getContentLength();
      writes.headSending(this);
    }
  }

  synchronized void accepted(long bytes, boolean carriesHead, long length) {
    accepted += bytes;
    if (carriesHead && head == HeadWrite.SENDING) {
      headLength = length;
      head = bytes >= length ? HeadWrite.WRITTEN : HeadWrite.UNWRITTEN;
    }
    complete |= head == HeadWrite.WRITTEN && contentLength >= 0 && accepted - headLength >= contentLength;
  }

  void sent(boolean last) {
    wrote(last, Optional.empty());
  }

  void notSent(boolean last, Throwable failure) {
    wrote(last, Optional.of(failure));
  }

  private void wrote(boolean last, Optional<Throwable> failure) {
    boolean succeeded = failure.isEmpty();
    synchronized (this) {
      sending--;
      writeFailed |= !succeeded;
      if (head == HeadWrite.SENDING) {
        head = succeeded ? HeadWrite.WRITTEN : HeadWrite.NONE;
        headRefusal = failure.orElse(null);
      }
      complete |= succeeded && last && head == HeadWrite.WRITTEN;
    }
    settle();
  }

  void ended() {
    writes.ended(this);
    synchronized (this) {
      ended = true;
    }
    settle();
  }

  private void settle() {
    Optional<String> line;
    synchronized (this) {
      if (settled || sending > 0 || !ended && (claimed == null || head == HeadWrite.NONE)) {
        return;
      }
      settled = true;
      line = claimed == null ? unclaimed() : claimedLine();
    }
    line.ifPresent(lines::write);
    lines.settled(this);
  }

  private Optional<String> claimedLine() {
    if (head != HeadWrite.WRITTEN) {
      return Optional.of(claimed.subject() + " " + RefusalReason.WITHOUT_ANSWER + " " + unwritten());
    }
    return switch (claimed.claim()) {
      case REFUSED -> Optional.of(claimed.subject() + " refused=" + escapedWords());
      case DENIED -> Optional.of(claimed.subject() + " decision=DENY");
      case AFTER_HEAD -> complete ? Optional.empty() : Optional.of(
          claimed.subject() + " failed-after-head " + status + " " + (writeFailed ? unwritten() : escapedWords())
      );
    };
  }

  private String escapedWords() {
    return DiagnosticsTarget.escaped(claimed.words());
  }

  private Optional<String> unclaimed() {
    if (complete) {
      return Optional.empty();
    }
    if (head == HeadWrite.WRITTEN) {
      return Optional.of(subject + " failed-after-head " + status + " " + unwritten());
    }
    return Optional.of(subject + " " + RefusalReason.WITHOUT_ANSWER + " " + unwritten());
  }

  String unwritten() {
    OptionalLong endedHere;
    OptionalLong closing;
    do {
      endedHere = writes.endedHereAt();
      closing = lines.closingSince();
    } while (!endedHere.equals(writes.endedHereAt()));
    if (endedHere.isPresent() && (closing.isEmpty() || endedHere.getAsLong() < closing.getAsLong())) {
      return RefusalReason.PROXY_ENDED;
    }
    return closing.isPresent() ? RefusalReason.of(new SandboxProxyClosedException()) : RefusalReason.CLIENTS_CONNECTION;
  }
}
