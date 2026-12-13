package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;
import java.util.function.LongConsumer;

interface MonitorEnrollment extends LongConsumer {

  Consumer<String> notices();

  static MonitorEnrollment of(LongConsumer enroll, Consumer<String> notices) {
    Preconditions.nonNull(enroll, "enroll");
    Preconditions.nonNull(notices, "notices");
    return new MonitorEnrollment() {
      @Override
      public void accept(long pid) {
        enroll.accept(pid);
      }

      @Override
      public Consumer<String> notices() {
        return notices;
      }
    };
  }

  static Consumer<String> noticesOf(LongConsumer enroll) {
    return enroll instanceof MonitorEnrollment enrollment ? enrollment.notices() : _ -> {};
  }
}
