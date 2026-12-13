package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.function.Function;

record MonitorReads(Function<Process, BackendExit> exitRead, Duration replyTimeout) {
}
