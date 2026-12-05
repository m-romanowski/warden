package dev.marcinromanowski.warden.core;

import java.util.Optional;

record UploadAfterAnswer(String answer, boolean endedBeforeWrites, long written, Throwable failure, long failedAfterRequestMillis,
                         long discarded, Optional<DrainEnd> drainEndedBy) {
}
