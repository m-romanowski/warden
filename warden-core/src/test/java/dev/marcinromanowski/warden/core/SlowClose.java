package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

record SlowClose(
    String close,
    String token,
    List<FollowUpCandidate> sparedPayloadChildren,
    List<TermDelivery> termDeliveries,
    List<Long> liveTokenChildren
) {

  static final int BUDGET_OF_EIGHTY_CLOSES = 66;

  static void requireWithinTheBudgetAndExplained(List<SlowClose> slow) {
    assertThat(slow)
        .hasSizeLessThanOrEqualTo(BUDGET_OF_EIGHTY_CLOSES)
        .allMatch(SlowClose::explained);
  }

  boolean explained() {
    return sparedOnlyChildrenForkedAfterTheRead() || termLostBetweenForkAndExec();
  }

  boolean sparedOnlyChildrenForkedAfterTheRead() {
    return !sparedPayloadChildren.isEmpty() && sparedPayloadChildren.stream()
        .allMatch(FollowUpCandidate::forkedAfterTheRead);
  }

  boolean termLostBetweenForkAndExec() {
    return sparedPayloadChildren.isEmpty() && !liveTokenChildren.isEmpty() && liveTokenChildren.stream()
        .allMatch(child -> termDeliveries.stream()
            .anyMatch(delivery -> delivery.pid() == child && delivery.termPendingOrHandlerInstalledWhileStillTheShell()));
  }
}
