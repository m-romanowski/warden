package dev.marcinromanowski.warden.core;

final class CountedReads implements CharSequence {

  private final String line;
  private long reads;

  CountedReads(String line) {
    this.line = line;
  }

  long reads() {
    return reads;
  }

  @Override
  public int length() {
    return line.length();
  }

  @Override
  public char charAt(int index) {
    reads++;
    return line.charAt(index);
  }

  @Override
  public CharSequence subSequence(int start, int end) {
    reads += end - start;
    return line.subSequence(start, end);
  }

  @Override
  public String toString() {
    reads += line.length();
    return line;
  }
}
