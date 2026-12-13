package dev.marcinromanowski.warden.core;

record OutsideGrantShape(String name, String tool, String made, LinuxPositiveControl onLinux) {

  @Override
  public String toString() {
    return name;
  }
}
