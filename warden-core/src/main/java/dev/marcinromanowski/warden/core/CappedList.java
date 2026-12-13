package dev.marcinromanowski.warden.core;

import java.util.List;

final class CappedList {

  static final int SHOWN = 8;

  private CappedList() {
  }

  static String joined(List<String> items, String separator) {
    if (items.size() <= SHOWN) {
      return String.join(separator, items);
    }
    return String.join(separator, items.subList(0, SHOWN)) + " and " + (items.size() - SHOWN) + " more";
  }
}
