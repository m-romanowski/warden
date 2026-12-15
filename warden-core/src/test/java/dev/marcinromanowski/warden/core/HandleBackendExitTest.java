package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Optional;
import org.junit.jupiter.api.Test;

class HandleBackendExitTest {

  @Test
  void handleThatEndsDuringTheListingGivesNoDescendants() {
    StubProcessHandle started = new StubProcessHandle();
    started.alive = true;
    started.descendants.add(new StubProcessHandle());
    started.onDescendants = () -> started.alive = false;

    assertThat(new HandleBackendExit(started.pid(), Optional.of(started)).descendants())
        .isEmpty();
  }

  @Test
  void handleAliveAfterTheListingGivesItsDescendants() {
    StubProcessHandle started = new StubProcessHandle();
    started.alive = true;
    StubProcessHandle descendant = new StubProcessHandle();
    started.descendants.add(descendant);

    assertThat(new HandleBackendExit(started.pid(), Optional.of(started)).descendants())
        .containsExactly(descendant);
  }
}
