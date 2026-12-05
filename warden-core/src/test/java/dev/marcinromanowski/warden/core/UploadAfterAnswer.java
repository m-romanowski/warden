package dev.marcinromanowski.warden.core;

record UploadAfterAnswer(String answer, boolean endedBeforeWrites, long written, Throwable failure, long failedAfterRequestMillis) {
}
