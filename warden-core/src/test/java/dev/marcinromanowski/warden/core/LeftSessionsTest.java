package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.util.Set;
import org.junit.jupiter.api.Test;

class LeftSessionsTest {

  private static final String BEFORE = "a".repeat(32);
  private static final String LEFT = "b".repeat(32);

  @Test
  void rowThatLeftaSessionLoadedFailsNamingItAndTheHelpersAnswerAfterItsUnload() throws IOException {
    ScriptedSessionSources sources = new ScriptedSessionSources(Set.of(BEFORE), Set.of("entry"));
    LeftSessions left = LeftSessions.of(sources);
    sources.load(LEFT);
    sources.answer("exit 75 warden-unload-decider: D1");

    Throwable thrown = catchThrowable(() -> left.requireNothingLeft(false));

    assertThat(thrown)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining(LEFT)
        .hasMessageContaining("exit 75 warden-unload-decider: D1")
        .hasMessageNotContaining(BEFORE);
    assertThat(sources.unloaded())
        .containsExactly(LEFT);
  }

  @Test
  void rowThatEndedWhatTheSweepThenFoundFailsNamingTheSweepsReport() throws IOException {
    ScriptedSessionSources sources = new ScriptedSessionSources(Set.of(), Set.of());
    LeftSessions left = LeftSessions.of(sources);
    sources.report("reclaimed abandoned sandbox session " + LEFT);

    Throwable thrown = catchThrowable(() -> left.requireNothingLeft(true));

    assertThat(thrown)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("the store sweep: reclaimed abandoned sandbox session " + LEFT);
  }

  @Test
  void rowThatLeftaStoreEntryFailsNamingIt() throws IOException {
    ScriptedSessionSources sources = new ScriptedSessionSources(Set.of(), Set.of("entry"));
    LeftSessions left = LeftSessions.of(sources);
    sources.enter(LEFT + ".lock");

    Throwable thrown = catchThrowable(() -> left.requireNothingLeft(false));

    assertThat(thrown)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("store entry " + LEFT + ".lock left")
        .hasMessageNotContaining("store entry entry");
  }

  @Test
  void endEndsOnlyItsOwnSessionAndSweepsNothing() throws IOException {
    ScriptedSessionSources sources = new ScriptedSessionSources(Set.of(BEFORE, LEFT), Set.of(BEFORE, LEFT));

    LeftSessions.end(sources, LEFT);

    assertThat(sources.ended())
        .containsExactly(LEFT);
    assertThat(sources.unloaded())
        .containsExactly(LEFT);
    assertThat(sources.sweeps())
        .isZero();
  }

  @Test
  void rowThatLeftNothingPassesAndUnloadsNothing() throws IOException {
    ScriptedSessionSources sources = new ScriptedSessionSources(Set.of(BEFORE), Set.of("entry"));
    LeftSessions left = LeftSessions.of(sources);

    left.requireNothingLeft(true);

    assertThat(sources.unloaded())
        .isEmpty();
  }
}
