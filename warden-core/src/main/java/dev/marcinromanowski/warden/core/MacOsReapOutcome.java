package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.util.List;

sealed interface MacOsReapOutcome permits ReapEnded, ReapDeadline, ReapSighted, ReapUnreadable {

  SandboxEndScanOutcome scan();

  List<Long> pids();
}
