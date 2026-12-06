package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.time.Duration;

@FunctionalInterface
interface SeatbeltProfileCheck {

  void verify(SeatbeltCommand profile, Path temporaryDirectory, Duration timeout);

}
