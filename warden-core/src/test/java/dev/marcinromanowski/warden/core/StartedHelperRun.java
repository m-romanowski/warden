package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

record StartedHelperRun(Process process, Path errors, long startedNanos, List<String> command) {

  HelperRun finished(Duration limit) {
    return HelperRun.finished(this, limit);
  }
}
