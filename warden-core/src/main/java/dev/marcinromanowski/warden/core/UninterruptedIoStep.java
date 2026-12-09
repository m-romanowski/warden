package dev.marcinromanowski.warden.core;

import java.io.IOException;

@FunctionalInterface
interface UninterruptedIoStep<T> {
  T run() throws IOException;
}
