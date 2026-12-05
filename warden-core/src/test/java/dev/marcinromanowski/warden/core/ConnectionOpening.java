package dev.marcinromanowski.warden.core;

import java.io.IOException;

@FunctionalInterface
interface ConnectionOpening<T> {

  T open() throws IOException;
}
