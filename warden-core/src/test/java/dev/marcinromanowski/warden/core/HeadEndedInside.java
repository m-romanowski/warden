package dev.marcinromanowski.warden.core;

import java.util.List;

record HeadEndedInside(String answer, List<String> lines) {

  static HeadEndedInside unanswered(String subject) {
    return new HeadEndedInside("nothing", List.of(subject + " " + RefusalReason.WITHOUT_ANSWER + " " + RefusalReason.CLIENTS_CONNECTION));
  }

  static HeadEndedInside answeredEarlyEof(String subject) {
    return new HeadEndedInside("400", List.of(subject + " refused=400 Early EOF"));
  }
}
