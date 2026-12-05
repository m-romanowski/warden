package dev.marcinromanowski.warden.core;

enum ExchangeState {
  HEAD,
  BODY,
  CHUNK_SIZE,
  CHUNK_DATA,
  CHUNK_DATA_END,
  TRAILER,
  IGNORED
}
