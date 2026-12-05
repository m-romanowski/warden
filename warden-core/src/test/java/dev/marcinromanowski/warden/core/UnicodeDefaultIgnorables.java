package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class UnicodeDefaultIgnorables {

  static final int TOTAL = 4174;

  private static final String FILE = "/unicode/DerivedCoreProperties-16.0.0-Default_Ignorable_Code_Point.txt";
  private static final Pattern ROW = Pattern.compile("^([0-9A-F]+)(?:\\.\\.([0-9A-F]+))?\\s*; Default_Ignorable_Code_Point\\b.*");
  private static final int HEX = 16;

  private UnicodeDefaultIgnorables() {
  }

  static List<Integer> fromTheUnicodeFile() throws IOException {
    List<Integer> codePoints = new ArrayList<>();
    try (InputStream file = UnicodeDefaultIgnorables.class.getResourceAsStream(FILE)) {
      String text = new String(file.readAllBytes(), StandardCharsets.UTF_8);
      for (String line : text.split("\n")) {
        Matcher row = ROW.matcher(line);
        if (row.matches()) {
          int first = Integer.parseInt(row.group(1), HEX);
          int last = row.group(2) == null ? first : Integer.parseInt(row.group(2), HEX);
          for (int codePoint = first; codePoint <= last; codePoint++) {
            codePoints.add(codePoint);
          }
        }
      }
    }
    return codePoints;
  }
}
