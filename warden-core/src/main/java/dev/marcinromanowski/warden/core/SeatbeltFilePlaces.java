package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

final class SeatbeltFilePlaces {

  static final SeatbeltFilePlaces OF_THIS_JVM = new SeatbeltFilePlaces(SeatbeltFilePlace::learnt);

  private final Function<Path, SeatbeltFilePlace> learning;
  private final Map<Path, SeatbeltFilePlace> known = new HashMap<>();

  SeatbeltFilePlaces(Function<Path, SeatbeltFilePlace> learning) {
    this.learning = Preconditions.nonNull(learning, "learning");
  }

  synchronized SeatbeltFilePlace of(Path userTemporaryDirectory) {
    SeatbeltFilePlace place = known.get(userTemporaryDirectory);
    if (place == null) {
      place = learning.apply(userTemporaryDirectory);
      known.put(userTemporaryDirectory, place);
    }
    return place;
  }
}
