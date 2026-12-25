package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import java.nio.file.Path;
import java.util.OptionalInt;

record SetupProblem(SandboxHostNotReadyReason reason, Path path, String what, OptionalInt installedContract) {

  SetupProblem(SandboxHostNotReadyReason reason, Path path, String what) {
    this(reason, path, what, OptionalInt.empty());
  }
}
