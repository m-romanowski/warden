package dev.marcinromanowski.warden.api;

import java.net.http.HttpHeaders;
import java.time.Duration;

record SilenceLine(Duration after, String line) {

  private static final Duration LONGEST = BrokeredUpstream.MAXIMUM_BODY_GAP_TIMEOUT;
  private static final String CODING = "Content-Encoding";
  private static final String UNCODED = "identity";

  SilenceLine {
    Preconditions.nonNull(after, "after");
    Preconditions.nonNull(line, "line");
    if (after.compareTo(BrokeredResponse.MINIMUM_SILENCE) < 0) {
      throw new IllegalArgumentException("silence " + after + " is below " + BrokeredResponse.MINIMUM_SILENCE);
    }
    if (after.compareTo(LONGEST) > 0) {
      throw new IllegalArgumentException("silence " + after + " is above " + LONGEST);
    }
    if (line.indexOf('\n') != line.length() - 1 || line.isEmpty() || line.indexOf('\r') >= 0) {
      throw new IllegalArgumentException("the line in a silence takes exactly one line feed, at its end, and no carriage return");
    }
  }

  void refuseaCodedBody(HttpHeaders headers) {
    for (String coding : headers.allValues(CODING)) {
      if (!UNCODED.equalsIgnoreCase(coding.strip())) {
        throw new IllegalArgumentException("a line in a silence would break a body with Content-Encoding " + coding);
      }
    }
  }
}
