package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

record SeatbeltCommand(Path sandboxExec, String flag, String profile) {

  static final String PROFILE_TEXT = "-p";
  static final String PROFILE_FILE = "-f";

  SeatbeltCommand {
    Preconditions.nonNull(sandboxExec, "sandboxExec");
    Preconditions.nonNull(flag, "flag");
    Preconditions.nonNull(profile, "profile");
    if (!flag.equals(PROFILE_TEXT) && !flag.equals(PROFILE_FILE)) {
      throw new IllegalArgumentException("sandbox-exec takes its profile by " + PROFILE_TEXT + " or " + PROFILE_FILE + ", not " + flag);
    }
  }

  static SeatbeltCommand byText(Path sandboxExec, String profile) {
    return new SeatbeltCommand(sandboxExec, PROFILE_TEXT, profile);
  }

  static SeatbeltCommand byFile(Path sandboxExec, Path profile) {
    return new SeatbeltCommand(sandboxExec, PROFILE_FILE, profile.toString());
  }

  List<String> wrap(List<String> command) {
    List<String> wrapped = new ArrayList<>();
    wrapped.add(sandboxExec.toString());
    for (int descriptor = 0; descriptor < 3; descriptor++) {
      wrapped.add("-D");
      wrapped.add("WARDEN_TTY_" + descriptor + "=/dev/null");
    }
    wrapped.add("-D");
    wrapped.add("WARDEN_EXISTING_TTYS=^$");
    wrapped.add(flag);
    wrapped.add(profile);
    wrapped.addAll(command);
    return wrapped;
  }
}
