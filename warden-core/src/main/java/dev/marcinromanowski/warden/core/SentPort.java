package dev.marcinromanowski.warden.core;

import java.util.regex.Pattern;

final class SentPort {

  private static final Pattern DIGITS = Pattern.compile("[0-9]{1,5}");
  private static final int HIGHEST = 65_535;

  private SentPort() {
  }

  static boolean readable(String authority) {
    String hostPort = authority.substring(authority.lastIndexOf('@') + 1);
    boolean anAddress = !hostPort.startsWith("[") && hostPort.indexOf(':') != hostPort.lastIndexOf(':');
    if (anAddress) {
      return true;
    }
    int colon = hostPort.startsWith("[") ? colonAfterBrackets(hostPort) : hostPort.lastIndexOf(':');
    if (colon < 0) {
      return true;
    }
    String port = hostPort.substring(colon + 1);
    return DIGITS.matcher(port)
        .matches() && Integer.parseInt(port) >= 1 && Integer.parseInt(port) <= HIGHEST;
  }

  private static int colonAfterBrackets(String hostPort) {
    int closing = hostPort.indexOf("]:");
    return closing < 0 ? -1 : closing + 1;
  }
}
