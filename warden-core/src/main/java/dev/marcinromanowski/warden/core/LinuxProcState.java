package dev.marcinromanowski.warden.core;

record LinuxProcState(long pid, char state, long parent, long group, long session, long foreground, long birth) {
  static LinuxProcState parse(String stat) {
    int opening = stat.indexOf('(');
    int closing = stat.lastIndexOf(')');
    if (opening < 1 || closing <= opening) {
      throw new IllegalArgumentException("Invalid proc stat identity");
    }
    String[] fields = stat.substring(closing + 1)
        .strip()
        .split("\\s+");
    if (fields.length < 20 || fields[0].length() != 1) {
      throw new IllegalArgumentException("Incomplete proc stat state");
    }
    return new LinuxProcState(Long.parseLong(stat.substring(0, opening)
        .strip()), fields[0].charAt(0),
        Long.parseLong(fields[1]), Long.parseLong(fields[2]), Long.parseLong(fields[3]),
        Long.parseLong(fields[5]), Long.parseLong(fields[19]));
  }

  boolean exited() {
    return state == 'Z' || state == 'X';
  }

  boolean stopped() {
    return state == 'T' || state == 't';
  }
}
