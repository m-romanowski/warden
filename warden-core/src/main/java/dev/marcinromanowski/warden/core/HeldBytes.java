package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;

final class HeldBytes extends ByteArrayOutputStream {

  byte[] bytes() {
    return buf;
  }
}
