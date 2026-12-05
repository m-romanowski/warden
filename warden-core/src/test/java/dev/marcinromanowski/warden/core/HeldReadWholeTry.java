package dev.marcinromanowski.warden.core;

record HeldReadWholeTry(boolean reached, String outcome, String missing) {

  static HeldReadWholeTry reached(String outcome) {
    return new HeldReadWholeTry(true, outcome, "");
  }

  static HeldReadWholeTry missed(String missing) {
    return new HeldReadWholeTry(false, "", missing);
  }
}
