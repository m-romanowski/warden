package dev.marcinromanowski.warden.core;

import java.io.EOFException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeoutException;
import java.util.function.Predicate;
import org.eclipse.jetty.client.HttpResponseException;
import org.eclipse.jetty.http.HttpException;
import org.eclipse.jetty.http.HttpStatus;

final class RefusalReason {

  static final int MAXIMUM_LENGTH = 120;
  static final String WITHOUT_ANSWER = "failed-without-answer";
  static final String CLIENTS_REQUEST = "the client's request ended early";
  static final String CLIENTS_CONNECTION = "the client's connection ended";
  static final String PROXY_ENDED = "the sandbox proxy ended the connection";
  static final String BAD_PORT = "Bad port";
  static final String HEAD_NOT_READ = "a head after a body the proxy could not count";
  static final String HEAD_UNREAD = "a head the proxy could not read";
  static final String RESERVED_FORWARD = "a reserved name no brokered upstream binds";
  static final String RESERVED_TUNNEL = "a reserved name is brokered over plain http only";
  static final String BROKERED_DISAGREES = "the request line and its parsed target disagree";
  static final String BROKERED_SCHEME = "a sentinel is brokered over plain http only";
  static final String BROKERED_PORT = "a sentinel is reached on port 80 only";
  static final String BROKERED_PATH = "the path is outside the brokered path grammar";
  static final String BROKERED_ROUTE = "no brokered route matches";
  static final String BROKERED_UPGRADE = "a brokered upstream does not upgrade";
  static final String BROKERED_FIELD = "a request field holds a value no upstream client sends";
  static final String BROKERED_TOO_LARGE = "the request body is above the brokered limit";
  static final String BROKERED_LIVE_CALLS = "the brokered upstream is at its live call limit";
  static final String BROKERED_FAILED = "the brokered answer failed";
  static final String BROKERED_TIMED_OUT = "no brokered answer within its answer timeout";
  static final String BROKERED_UPLOAD_IDLE = "the client's upload went silent";
  static final String BROKERED_STOPPED = "the brokered answer stopped";
  static final String BROKERED_GAP = "the brokered answer went silent past its gap timeout";

  private static final String CONNECTION_FAILED = "the connection failed";
  private static final String CONNECTION_FAILED_AFTER_HEAD = "the connection failed before the response ended";
  private static final String EXCHANGE_FAILED = "the exchange failed";
  private static final String RESPONSE_FAILED = "the response failed after its head";

  private static final Set<String> JETTYS_FIXED_REASONS = Set.of(
      "Bad authority", "Bad Authority", "Bad HostPort", "Bad IPv6 host", "Bad IPv6 port", BAD_PORT, "Bad Port", "Blank port",
      "Bad Scheme", "Bad URI", "No Authority"
  );
  private static final List<RefusalWords> WORDS = List.of(
      new RefusalWords(SandboxProxyClosedException.class::isInstance, "the sandbox proxy closed", "the sandbox proxy closed"),
      new RefusalWords(UnknownHostException.class::isInstance, "name does not resolve", "name does not resolve"),
      new RefusalWords(ConnectException.class::isInstance, "connection refused", "connection refused"),
      new RefusalWords(SocketTimeoutException.class::isInstance, "connect timeout", "connect timeout"),
      new RefusalWords(
          TimeoutException.class::isInstance, "no response within the idle timeout", "no more of the response within the idle timeout"
      ),
      new RefusalWords(HttpResponseException.class::isInstance, "a response it cannot read", "a response it cannot read"),
      new RefusalWords(EOFException.class::isInstance, "closed before a response", "closed before the response ended")
  );

  private RefusalReason() {
  }

  static String answeredBeforeTheUploadFailed(int answered) {
    return "the origin answered " + answered + " and then the upload to it failed";
  }

  static String upstream(Throwable failure, int status) {
    Optional<PrivateAddressRefusal> privateAddress = PrivateAddressRefusal.in(failure);
    if (privateAddress.isPresent()) {
      return "private-or-local-address " + privateAddress.get()
          .addressText();
    }
    Optional<OwnAddressCheckRefusal> ownAddress = OwnAddressCheckRefusal.in(failure);
    if (ownAddress.isPresent()) {
      return ownAddress.get()
          .reasonAndAddress();
    }
    return status + " " + of(failure);
  }

  static boolean closedBeforeTheExchange(Throwable failure) {
    return anyCause(failure, SandboxProxyClosedException.class::isInstance);
  }

  static boolean lineAlreadyWritten(Throwable failure) {
    return anyCause(failure, cause -> cause instanceof SandboxProxyClosedException || cause instanceof LineWrittenException);
  }

  static int status(Throwable failure) {
    return anyCause(failure, cause -> cause instanceof TimeoutException || cause instanceof SocketTimeoutException)
        ? HttpStatus.GATEWAY_TIMEOUT_504 : HttpStatus.BAD_GATEWAY_502;
  }

  static String of(Throwable failure) {
    return words(failure, false);
  }

  static String afterHead(Throwable failure) {
    return words(failure, true);
  }

  private static String words(Throwable failure, boolean afterHead) {
    for (RefusalWords words : WORDS) {
      if (anyCause(failure, words.matches())) {
        return afterHead ? words.afterHead() : words.beforeHead();
      }
    }
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (cause instanceof IllegalArgumentException && cause.getMessage() != null && JETTYS_FIXED_REASONS.contains(cause.getMessage())) {
        return cause.getMessage();
      }
    }
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (cause instanceof HttpException http) {
        boolean wrapsaMessage = http.getReason() != null && cause.getCause() != null && http.getReason()
            .equals(cause.getCause()
                .getMessage());
        return http.getReason() == null || wrapsaMessage ? HttpStatus.getMessage(http.getCode()) : bounded(http.getReason());
      }
    }
    if (anyCause(failure, IOException.class::isInstance)) {
      return afterHead ? CONNECTION_FAILED_AFTER_HEAD : CONNECTION_FAILED;
    }
    return afterHead ? RESPONSE_FAILED : EXCHANGE_FAILED;
  }

  private static boolean anyCause(Throwable failure, Predicate<Throwable> matches) {
    for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
      if (matches.test(cause)) {
        return true;
      }
    }
    return false;
  }

  private static String bounded(String reason) {
    return reason.length() <= MAXIMUM_LENGTH ? reason : reason.substring(0, MAXIMUM_LENGTH);
  }
}
