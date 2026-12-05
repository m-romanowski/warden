package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class DenyOutcomeMarkerTest {

  @Test
  void keepsNoMarkerInsideAnother() {
    List<String> overlaps = new ArrayList<>();
    for (DenyOutcome one : DenyOutcome.values()) {
      for (DenyOutcome other : DenyOutcome.values()) {
        if (one != other && !one.marker()
            .isEmpty() && !other.marker()
            .isEmpty() && other.marker()
            .contains(one.marker())) {
          overlaps.add(one + " inside " + other);
        }
      }
    }
    assertThat(overlaps)
        .isEmpty();
  }

  @Test
  void givesEveryProbedOutcomeItsOwnMarker() {
    for (DenyOutcome outcome : DenyOutcome.values()) {
      if (outcome.printed()) {
        assertThat(outcome.marker())
            .isNotEmpty();
      }
    }
  }
}
