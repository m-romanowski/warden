package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.ByteBuffer;

interface DrainFill {

  int into(ByteBuffer buffer) throws IOException;
}
