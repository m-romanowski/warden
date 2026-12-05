package dev.marcinromanowski.warden.core;

record TermDelivery(
    long pid,
    String commandLineRightAfterTheTerm,
    long pendingSignalsRightAfterTheTerm,
    long sharedPendingSignalsRightAfterTheTerm,
    long signalsWithHandlerRightAfterTheTerm
) {

  private static final long TERM = 1L << 14;

  boolean termPendingOrHandlerInstalledWhileStillTheShell() {
    boolean reached = ((pendingSignalsRightAfterTheTerm | sharedPendingSignalsRightAfterTheTerm | signalsWithHandlerRightAfterTheTerm)
        & TERM) != 0;
    return reached && commandLineRightAfterTheTerm.contains("-c trap 'echo payload-term");
  }
}
