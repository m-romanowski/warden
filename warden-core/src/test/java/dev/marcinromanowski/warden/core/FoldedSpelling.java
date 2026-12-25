package dev.marcinromanowski.warden.core;

import java.text.Normalizer;

enum FoldedSpelling {
  RULE_IN_LOWER_CASE_AND_FILE_IN_UPPER_CASE("locked", "LOCKED"),
  RULE_IN_LOWER_CASE_AND_FILE_CAPITALISED("locked", "Locked"),
  RULE_IN_UPPER_CASE_AND_FILE_IN_LOWER_CASE("LOCKED", "locked"),
  RULE_COMPOSED_AND_FILE_DECOMPOSED(accented(Normalizer.Form.NFC), accented(Normalizer.Form.NFD)),
  RULE_DECOMPOSED_AND_FILE_COMPOSED(accented(Normalizer.Form.NFD), accented(Normalizer.Form.NFC));

  private final String inTheRule;
  private final String atTheFile;

  FoldedSpelling(String inTheRule, String atTheFile) {
    this.inTheRule = inTheRule;
    this.atTheFile = atTheFile;
  }

  private static String accented(Normalizer.Form form) {
    return Normalizer.normalize("café", form);
  }

  String inTheRule() {
    return inTheRule;
  }

  String atTheFile() {
    return atTheFile;
  }
}
