package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class InstalledHelperSessionSources implements LeftSessionSources {

  private static final Pattern SESSION_PROFILE = Pattern.compile("^warden-(?:bwrap|unpriv|denies|sandbox)-([0-9a-f]{32})(?://.*)?$");

  @Override
  public Set<String> loadedIds() throws IOException {
    Set<String> ids = new TreeSet<>();
    for (String profile : LinuxSessionState.wardenProfiles()) {
      Matcher matched = SESSION_PROFILE.matcher(profile);
      if (matched.matches()) {
        ids.add(matched.group(1));
      }
    }
    return ids;
  }

  @Override
  public Set<String> storeEntries() throws IOException {
    return new TreeSet<>(LinuxSessionState.sessionEntries());
  }

  @Override
  public List<String> sweep() {
    List<String> reports = new ArrayList<>();
    BwrapSessionStore.sweep(reports::add, TestHostTools.SUDO);
    return reports;
  }

  @Override
  public void endEntry(String sessionId) throws IOException {
    Path root = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(sessionId);
    Optional<BwrapSessionLock> lock = BwrapSessionLock.tryAcquire(root);
    if (lock.isPresent()) {
      BwrapSession session = new BwrapSession(root, lock.get(), SandboxTimeouts.defaults(), _ -> {}, TestHostTools.SUDO);
      session.release();
    }
  }

  @Override
  public String unload(String sessionId) throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of("/bin/sh", "-c", "exec \"$@\" 2>&1", "sh", "/usr/bin/sudo", "-n",
        AppArmorSessionPolicy.POLICY_HELPER.toString(), "unload", sessionId));
    return "exit " + result.exitCode() + " " + result.output()
        .lines()
        .filter(line -> line.startsWith(HelperRun.DECIDER))
        .reduce((first, second) -> second)
        .orElse(result.output()
            .strip());
  }
}
