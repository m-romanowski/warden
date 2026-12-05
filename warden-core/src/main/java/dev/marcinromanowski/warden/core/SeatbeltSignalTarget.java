package dev.marcinromanowski.warden.core;

enum SeatbeltSignalTarget {
  SELF("self"),
  CHILDREN("children"),
  SAME_SANDBOX("same-sandbox"),
  OTHERS("others");

  private final String sbplName;

  SeatbeltSignalTarget(String sbplName) {
    this.sbplName = sbplName;
  }

  String sbplName() {
    return sbplName;
  }
}
