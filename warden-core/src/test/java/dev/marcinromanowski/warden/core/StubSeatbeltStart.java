package dev.marcinromanowski.warden.core;

import java.util.function.LongConsumer;

@FunctionalInterface
interface StubSeatbeltStart {

  Process start(String proxyUrl, LongConsumer enrollRoot);
}
