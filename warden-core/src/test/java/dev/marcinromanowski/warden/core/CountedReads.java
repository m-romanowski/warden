package dev.marcinromanowski.warden.core;

final class CountedReads implements CharSequence {

  private final String line;
  private final long[] counts;

  CountedReads(String line) {
    this(line, new long[2]);
  }

  private CountedReads(String line, long[] counts) {
    this.line = line;
    this.counts = counts;
  }

  long reads() {
    return counts[0];
  }

  long copies() {
    return counts[1];
  }

  @Override
  public int length() {
    return line.length();
  }

  @Override
  public char charAt(int index) {
    counts[0]++;
    return line.charAt(index);
  }

  @Override
  public CharSequence subSequence(int start, int end) {
    counts[0] += end - start;
    return new CountedReads(line.substring(start, end), counts);
  }

  @Override
  public String toString() {
    counts[1]++;
    return line;
  }
}
