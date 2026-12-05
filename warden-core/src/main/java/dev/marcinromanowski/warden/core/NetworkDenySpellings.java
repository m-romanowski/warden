package dev.marcinromanowski.warden.core;

import com.ibm.icu.text.IDNA;
import com.ibm.icu.text.StringPrepParseException;
import dev.marcinromanowski.warden.api.CanonicalHost;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class NetworkDenySpellings {

  private static final String ACE_PREFIX = "xn--";
  private static final String WILDCARD_PREFIX = "*.";
  private static final String LABEL_SEPARATOR = "\\.";
  private static final int SHARP_S = 'ß';
  private static final String SHARP_S_FOLDED = "ss";
  private static final int FINAL_SIGMA = 'ς';
  private static final int SIGMA = 'σ';
  private static final Set<Integer> DROPPED = Set.of(0x200C, 0x200D, 0x1806);
  private static final IDNA NON_TRANSITIONAL = IDNA.getUTS46Instance(IDNA.NONTRANSITIONAL_TO_UNICODE);
  private static final List<Integer> REMAPPED_COMPATIBILITY_IDEOGRAPHS = List.of(0x2F868, 0x2F874, 0x2F91F, 0x2F95F, 0x2F9BF);
  private static final Map<Integer, Integer> CURRENT_FOR_UNICODE_THREE_TWO = currentForUnicodeThreeTwo();

  private NetworkDenySpellings() {
  }

  static boolean covers(String canonicalPattern, CanonicalHost candidate) {
    if (NetworkHostMatcher.matches(canonicalPattern, candidate)) {
      return true;
    }
    if (candidate.isAddressLiteral()) {
      return false;
    }
    boolean suffix = canonicalPattern.startsWith(WILDCARD_PREFIX);
    String[] patternLabels = (suffix ? canonicalPattern.substring(WILDCARD_PREFIX.length()) : canonicalPattern)
        .split(LABEL_SEPARATOR);
    String[] candidateLabels = candidate.text()
        .split(LABEL_SEPARATOR);
    int offset = candidateLabels.length - patternLabels.length;
    if (suffix ? offset < 1 : offset != 0) {
      return false;
    }
    for (int index = 0; index < patternLabels.length; index++) {
      String deniedKey = key(patternLabels[index]);
      if (!deniedKey.equals(key(candidateLabels[offset + index]))) {
        return false;
      }
    }
    return true;
  }

  static String key(String asciiLabel) {
    String unicode = asciiLabel.startsWith(ACE_PREFIX) ? unicode(asciiLabel) : asciiLabel;
    StringBuilder folded = new StringBuilder();
    unicode.codePoints()
        .forEach(codePoint -> fold(codePoint, folded));
    return folded.toString();
  }

  private static void fold(int codePoint, StringBuilder folded) {
    if (DROPPED.contains(codePoint)) {
      return;
    }
    if (codePoint == SHARP_S) {
      folded.append(SHARP_S_FOLDED);
      return;
    }
    int same = codePoint == FINAL_SIGMA ? SIGMA : codePoint;
    folded.appendCodePoint(CURRENT_FOR_UNICODE_THREE_TWO.getOrDefault(same, same));
  }

  private static Map<Integer, Integer> currentForUnicodeThreeTwo() {
    Map<Integer, Integer> mappings = new HashMap<>();
    for (int ideograph : REMAPPED_COMPATIBILITY_IDEOGRAPHS) {
      String spelled = Character.toString(ideograph);
      String current = unicode(spelledLabel(spelled));
      String unicodeThreeTwo = unicode(idna2003(spelled));
      mappings.put(unicodeThreeTwo.codePointAt(0), current.codePointAt(0));
    }
    return Map.copyOf(mappings);
  }

  private static String spelledLabel(String unicodeLabel) {
    StringBuilder ascii = new StringBuilder();
    NON_TRANSITIONAL.labelToASCII(unicodeLabel, ascii, new IDNA.Info());
    return ascii.toString();
  }

  @SuppressWarnings("deprecation")
  private static String idna2003(String unicodeLabel) {
    try {
      return IDNA.convertToASCII(unicodeLabel, IDNA.DEFAULT)
          .toString();
    } catch (StringPrepParseException noSpelling) {
      throw new IllegalStateException("IDNA 2003 spells no remapped compatibility ideograph", noSpelling);
    }
  }

  private static String unicode(String asciiLabel) {
    StringBuilder unicode = new StringBuilder();
    NON_TRANSITIONAL.labelToUnicode(asciiLabel, unicode, new IDNA.Info());
    return unicode.toString();
  }
}
