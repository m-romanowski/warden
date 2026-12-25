package dev.marcinromanowski.warden.api;

import java.time.Duration;

record BrokeredTunables(Duration answerTimeout, Duration bodyGapTimeout, long requestBodyLimit, int liveCallLimit) {

  BrokeredTunables withAnswerTimeout(Duration given) {
    return new BrokeredTunables(given, bodyGapTimeout, requestBodyLimit, liveCallLimit);
  }

  BrokeredTunables withBodyGapTimeout(Duration given) {
    return new BrokeredTunables(answerTimeout, given, requestBodyLimit, liveCallLimit);
  }

  BrokeredTunables withRequestBodyLimit(long given) {
    return new BrokeredTunables(answerTimeout, bodyGapTimeout, given, liveCallLimit);
  }

  BrokeredTunables withLiveCallLimit(int given) {
    return new BrokeredTunables(answerTimeout, bodyGapTimeout, requestBodyLimit, given);
  }
}
