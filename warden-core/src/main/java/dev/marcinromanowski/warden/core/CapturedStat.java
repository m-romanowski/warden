package dev.marcinromanowski.warden.core;

import java.util.Optional;

record CapturedStat(char state, long parent, long flags, long cpuTicks, long startTicks) {

  private static final int PARENT_AFTER_THE_STATE = 1;
  private static final int FLAGS_AFTER_THE_STATE = 6;
  private static final int USER_TIME_AFTER_THE_STATE = 11;
  private static final int SYSTEM_TIME_AFTER_THE_STATE = 12;
  private static final int START_AFTER_THE_STATE = 19;
  private static final long PF_EXITING = 0x4;

  static Optional<CapturedStat> parse(String stat) {
    try {
      String[] afterTheName = stat.substring(stat.lastIndexOf(')') + 2)
          .trim()
          .split("\\s+");
      return Optional.of(new CapturedStat(afterTheName[0].charAt(0), Long.parseLong(afterTheName[PARENT_AFTER_THE_STATE]),
          Long.parseLong(afterTheName[FLAGS_AFTER_THE_STATE]), Long.parseLong(afterTheName[USER_TIME_AFTER_THE_STATE]) + Long.parseLong(
          afterTheName[SYSTEM_TIME_AFTER_THE_STATE]), Long.parseLong(afterTheName[START_AFTER_THE_STATE])));
    } catch (RuntimeException unparsable) {
      return Optional.empty();
    }
  }

  boolean ended() {
    return state == 'Z' || state == 'X';
  }

  boolean exiting() {
    return (flags & PF_EXITING) != 0;
  }
}
