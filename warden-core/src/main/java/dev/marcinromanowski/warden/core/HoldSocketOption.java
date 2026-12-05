package dev.marcinromanowski.warden.core;

enum HoldSocketOption {
  IPV6_V6ONLY(41, 27),
  SO_REUSEADDR(0xffff, 0x4),
  SO_REUSEPORT(0xffff, 0x200);

  private final int level;
  private final int name;

  HoldSocketOption(int level, int name) {
    this.level = level;
    this.name = name;
  }

  int level() {
    return level;
  }

  int optionName() {
    return name;
  }
}
