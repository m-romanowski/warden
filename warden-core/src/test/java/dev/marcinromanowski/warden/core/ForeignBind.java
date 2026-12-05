package dev.marcinromanowski.warden.core;

record ForeignBind(String family, int v6only, String address, boolean reuseAddress, boolean reusePort) {

  String spec() {
    return family + "," + v6only + "," + address + "," + (reuseAddress ? 1 : 0) + "," + (reusePort ? 1 : 0);
  }

  boolean mapped() {
    return address.startsWith("::ffff:");
  }

  @Override
  public String toString() {
    return family + " V6ONLY=" + v6only + " " + address + " SO_REUSEADDR=" + (reuseAddress ? 1 : 0) + " SO_REUSEPORT="
        + (reusePort ? 1 : 0);
  }
}
