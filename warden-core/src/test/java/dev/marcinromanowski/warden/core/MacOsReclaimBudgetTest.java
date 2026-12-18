package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class MacOsReclaimBudgetTest {

  private static final Duration TOTAL = Duration.ofSeconds(5);

  private final AtomicLong now = new AtomicLong(1_000);

  @Test
  void firstRecordGetsTheWholeBudgetAndLaterOnesWhatIsLeftUntilItIsSpent() {
    MacOsReclaimBudget budget = new MacOsReclaimBudget(TOTAL, false, now::get);

    final Optional<Duration> fresh = budget.next();
    now.addAndGet(Duration.ofSeconds(2)
        .toNanos());
    final Optional<Duration> partlySpent = budget.next();
    now.addAndGet(TOTAL.minusSeconds(2)
        .toNanos() - 1);
    final Optional<Duration> lastNanosecond = budget.next();
    now.incrementAndGet();
    final Optional<Duration> atTheDeadline = budget.next();
    now.addAndGet(Duration.ofSeconds(60)
        .toNanos());
    Optional<Duration> past = budget.next();

    assertThat(fresh)
        .contains(TOTAL);
    assertThat(partlySpent)
        .contains(Duration.ofSeconds(3));
    assertThat(lastNanosecond)
        .contains(Duration.ofNanos(1));
    assertThat(atTheDeadline)
        .isEmpty();
    assertThat(past)
        .isEmpty();
  }

  @Test
  void budgetStartsAtTheFirstRecordItReachesNotWhenItIsMade() {
    MacOsReclaimBudget budget = new MacOsReclaimBudget(TOTAL, false, now::get);
    now.addAndGet(Duration.ofMinutes(10)
        .toNanos());

    assertThat(budget.next())
        .contains(TOTAL);
    assertThat(budget.next())
        .contains(TOTAL);
  }

  @Test
  void overrunTheReclaimJavadocNamesIsTheOwnersReapFloor() {
    assertThat(MacOsSessionOwner.REAP_FLOOR)
        .isEqualTo(SandboxTimeouts.MINIMUM_ABANDONED_SESSION_RECLAIM);
  }

  @Test
  void waitedBudgetStillCountsItsTimeAndSaysItWaited() {
    MacOsReclaimBudget budget = new MacOsReclaimBudget(TOTAL, true, now::get);

    Optional<Duration> first = budget.next();

    assertThat(budget.waited())
        .isTrue();
    assertThat(first)
        .contains(TOTAL);
    assertThat(budget.total())
        .isEqualTo(TOTAL);
  }
}
