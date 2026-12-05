package dev.marcinromanowski.warden.core;

import java.util.OptionalLong;

record FollowUpCandidate(long pid, OptionalLong start, String commandLine, OptionalLong readBeforeTheTerm) {

  boolean forkedAfterTheRead() {
    return readBeforeTheTerm.isPresent() && pid > readBeforeTheTerm.getAsLong();
  }
}
