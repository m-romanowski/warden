package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

final class KernelProfiles {

  private static final String PARSER = GeneratedPolicyHelper.INSTALLED_PARSER.toString();

  private KernelProfiles() {
  }

  static void add(Path scratch, String name, String body) throws IOException {
    parse(scratch, name, "-a", "profile " + name + " flags=(attach_disconnected) {\n" + body + "}\n");
  }

  static void addText(Path scratch, String name, String text) throws IOException {
    parse(scratch, name, "-a", text);
  }

  static void remove(Path scratch, String name) throws IOException {
    parse(scratch, name, "-R", "profile " + name + " {\n}\n");
  }

  static List<String> of(String sessionId) throws IOException {
    return LinuxSessionState.wardenProfiles()
        .stream()
        .filter(profile -> profile.contains(sessionId))
        .toList();
  }

  private static void parse(Path scratch, String name, String action, String text) throws IOException {
    Path policy = Files.writeString(scratch.resolve(name + action), text);
    DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/sudo", "-n", PARSER, "-K", action, policy.toString())));
  }
}
