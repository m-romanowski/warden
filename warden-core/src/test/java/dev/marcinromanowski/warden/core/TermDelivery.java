package dev.marcinromanowski.warden.core;

record TermDelivery(
    long pid,
    boolean statusRead,
    String commandLineRightAfterTheTerm,
    long pendingSignalsRightAfterTheTerm,
    long sharedPendingSignalsRightAfterTheTerm,
    long signalsWithHandlerRightAfterTheTerm,
    long ignoredSignalsRightAfterTheTerm
) {

  private static final long TERM = 1L << 14;

  boolean termTakenWhileStillTheShell() {
    return statusRead && (ignoredSignalsRightAfterTheTerm & TERM) == 0 && commandLineRightAfterTheTerm.contains(
        "-c trap 'echo payload-term");
  }
}
