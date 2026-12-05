package dev.marcinromanowski.warden.core;

enum Utf8HostStreamState {
  HEAD,
  BODY,
  CHUNK_SIZE,
  CHUNK_DATA,
  CHUNK_DATA_END,
  TRAILER,
  PASSTHROUGH
}
