package dev.marcinromanowski.warden.core;

import java.util.Set;
import java.util.function.IntUnaryOperator;

record ProxyPortChoice(IntUnaryOperator portForAttempt, Set<Integer> avoided) {

  ProxyPortChoice {
    Preconditions.nonNull(portForAttempt, "portForAttempt");
    avoided = Set.copyOf(Preconditions.nonNull(avoided, "avoided"));
  }
}
