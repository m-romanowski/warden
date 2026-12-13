package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.function.Consumer;

interface AbandonedStart {

  void afterTheStartEnds(Consumer<Optional<BackendExit>> then);
}
