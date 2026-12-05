package dev.marcinromanowski.warden.core;

import java.util.LinkedHashMap;
import java.util.Map;

final class BackslashValues {

  private static final String BACKSLASH = "\\";
  private static final int ONLY_BACKSLASHES = 7;

  private BackslashValues() {
  }

  static Map<String, String> singleLine() {
    StringBuilder everyPrintable = new StringBuilder();
    for (char printable = ' '; printable <= '~'; printable++) {
      everyPrintable.append(BACKSLASH)
          .append(printable);
    }
    Map<String, String> values = new LinkedHashMap<>();
    values.put("BACKSLASH_INSIDE", "a" + BACKSLASH + "b");
    values.put("BACKSLASH_TRAILING", PayloadParityProbe.DECOY + BACKSLASH);
    values.put("BACKSLASH_DOUBLED", BACKSLASH + BACKSLASH);
    values.put("BACKSLASH_N", BACKSLASH + "n");
    values.put("BACKSLASH_BEFORE_EVERY_PRINTABLE", everyPrintable.toString());
    values.put("BACKSLASH_ONLY", BACKSLASH.repeat(ONLY_BACKSLASHES));
    return values;
  }

  static String multiLine(int index) {
    return PayloadParityProbe.DECOY + "-" + index + "\n\nline\n";
  }
}
