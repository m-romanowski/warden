package dev.marcinromanowski.warden.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

final class ConnectionRecord {

  private final int limit;
  private byte[] bytes = new byte[8192];
  private int size;
  private boolean passedTheLimit;

  ConnectionRecord(int limit) {
    this.limit = limit;
  }

  synchronized boolean append(byte[] buffer, int length) {
    int kept = Math.min(length, limit - size);
    if (size + kept > bytes.length) {
      bytes = Arrays.copyOf(bytes, Math.min(limit, Math.max(bytes.length * 2, size + kept)));
    }
    System.arraycopy(buffer, 0, bytes, size, kept);
    size += kept;
    passedTheLimit |= kept < length;
    return !passedTheLimit;
  }

  synchronized int size() {
    return size;
  }

  synchronized boolean passedTheLimit() {
    return passedTheLimit;
  }

  synchronized String text() {
    return new String(bytes, 0, size, StandardCharsets.ISO_8859_1);
  }
}
