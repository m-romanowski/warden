package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.util.Collections;
import java.util.List;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;

class SlowCloseTest {

  private static final String TOKEN = "3000.123456";
  private static final String SHELL = "/usr/bin/dash -c trap 'echo payload-term; helper & wait; exit 0' TERM; /bin/sleep " + TOKEN
      + " & wait";
  private static final long TERM = 1L << 14;

  @Test
  void slowCloseIsLostBetweenForkAndExecOnlyWhenItsLiveChildTookTheTermWhileStillTheShellAndDidNotIgnoreIt() {
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, SHELL, 0, 0, 0, 0)))
        .isTrue();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, SHELL, TERM, 0, 0, 0)))
        .isTrue();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, SHELL, 0, TERM, 0, 0)))
        .isTrue();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, SHELL, 0, 0, TERM, 0)))
        .isTrue();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, "/usr/bin/sleep " + TOKEN, 0, 0, TERM, 0)))
        .isFalse();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, "/usr/bin/sleep " + TOKEN, 0, 0, 0, 0)))
        .isFalse();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4243, true, SHELL, TERM, 0, 0, 0)))
        .isFalse();
  }

  @Test
  void slowCloseWhoseLiveChildIgnoredTheTermIsNotLostBetweenForkAndExecEvenWithTheTermPendingWhileBlocked() {
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, SHELL, 0, 0, 0, TERM)))
        .isFalse();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, SHELL, TERM, 0, 0, TERM)))
        .isFalse();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, true, SHELL, 0, TERM, 0, TERM)))
        .isFalse();
  }

  @Test
  void slowCloseWhoseLiveChildsStatusWentUnreadIsNotLostBetweenForkAndExec() {
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, false, SHELL, 0, 0, 0, 0)))
        .isFalse();
    assertThat(lostBetweenForkAndExec(new TermDelivery(4242, false, SHELL, 0, 0, TERM, 0)))
        .isFalse();
  }

  @Test
  void slowClosesUpToTheBudgetThatAreExplainedPassAndOneMoreFails() {
    assertThat(catchThrowable(() -> SlowClose.requireWithinTheBudgetAndExplained(explained(SlowClose.BUDGET_OF_EIGHTY_CLOSES))))
        .isNull();
    assertThat(catchThrowable(() -> SlowClose.requireWithinTheBudgetAndExplained(explained(SlowClose.BUDGET_OF_EIGHTY_CLOSES + 1))))
        .isInstanceOf(AssertionError.class);
  }

  @Test
  void roundThatMissesEveryChildMakesEachOfTheEightyClosesSlowAndFails() {
    assertThat(catchThrowable(() -> SlowClose.requireWithinTheBudgetAndExplained(explained(80))))
        .isInstanceOf(AssertionError.class);
  }

  @Test
  void slowCloseThatNamesNoSparedChildFailsWhateverTheCount() {
    SlowClose unexplained = new SlowClose("constructed", TOKEN, List.of(), List.of(), List.of());

    assertThat(catchThrowable(() -> SlowClose.requireWithinTheBudgetAndExplained(List.of(unexplained))))
        .isInstanceOf(AssertionError.class);
  }

  private static List<SlowClose> explained(int count) {
    SlowClose spared = new SlowClose("constructed", TOKEN, List.of(new FollowUpCandidate(4243, OptionalLong.of(1), "/bin/sleep " + TOKEN,
        OptionalLong.of(4242))), List.of(), List.of(4243L));
    return Collections.nCopies(count, spared);
  }

  private static boolean lostBetweenForkAndExec(TermDelivery delivery) {
    return new SlowClose("constructed", TOKEN, List.of(), List.of(delivery), List.of(4242L))
        .explained();
  }
}
