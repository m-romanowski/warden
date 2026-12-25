package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

final class ScriptedHostToolFacts implements HostToolFacts {

  static final int ROOT_DIRECTORY = 0b111_101_101;
  static final int ROOT_PROGRAM = 0b111_101_101;
  static final int SETUID_PROGRAM = 0b100_111_101_101;
  static final byte[] ELF = {0x7F, 'E', 'L', 'F'};
  static final long EXT4 = 0xEF53L;

  private final Map<Path, HostToolEntry> entries = new HashMap<>();
  private final Map<Path, byte[]> heads = new HashMap<>();
  private final Map<Path, StatfsMagic> fileSystems = new HashMap<>();
  private final Map<Path, Boolean> readOnly = new HashMap<>();
  private final Map<Path, String> failing = new HashMap<>();

  static ScriptedHostToolFacts linuxFloor() {
    ScriptedHostToolFacts facts = new ScriptedHostToolFacts();
    for (String directory : new String[] {"/", "/usr", "/usr/bin", "/usr/sbin", "/usr/local", "/usr/local/sbin", "/usr/lib",
        "/usr/lib/cargo", "/usr/lib/cargo/bin", "/etc", "/etc/alternatives", "/opt"}) {
      facts.directory(directory, 0, ROOT_DIRECTORY);
    }
    facts.link("/bin", 0, "usr/bin");
    facts.link("/sbin", 0, "usr/sbin");
    facts.link("/usr/bin/sudo", 0, "/etc/alternatives/sudo");
    facts.link("/etc/alternatives/sudo", 0, "/usr/lib/cargo/bin/sudo");
    facts.program("/usr/lib/cargo/bin/sudo", 0, SETUID_PROGRAM);
    facts.program("/usr/bin/bwrap", 0, ROOT_PROGRAM);
    facts.link("/usr/bin/socat", 0, "socat1");
    facts.program("/usr/bin/socat1", 0, ROOT_PROGRAM);
    facts.link("/usr/bin/sleep", 0, "../lib/cargo/bin/sleep");
    facts.program("/usr/lib/cargo/bin/sleep", 0, ROOT_PROGRAM);
    facts.link("/usr/bin/sh", 0, "dash");
    facts.program("/usr/bin/dash", 0, ROOT_PROGRAM);
    facts.file("/usr/local/sbin/warden-apparmor-policy", 0, ROOT_PROGRAM, "#!/bin/sh\nexit 0\n".getBytes(StandardCharsets.US_ASCII));
    return facts;
  }

  ScriptedHostToolFacts directory(String path, int owner, int mode) {
    entries.put(Path.of(path), new HostToolEntry(HostToolKind.DIRECTORY, owner, mode, Optional.empty()));
    return this;
  }

  ScriptedHostToolFacts link(String path, int owner, String target) {
    entries.put(Path.of(path), new HostToolEntry(HostToolKind.LINK, owner, 0b111_111_111, Optional.of(Path.of(target))));
    return this;
  }

  ScriptedHostToolFacts program(String path, int owner, int mode) {
    return file(path, owner, mode, ELF);
  }

  ScriptedHostToolFacts file(String path, int owner, int mode, byte[] head) {
    entries.put(Path.of(path), new HostToolEntry(HostToolKind.FILE, owner, mode, Optional.empty()));
    heads.put(Path.of(path), head);
    return this;
  }

  ScriptedHostToolFacts magic(String path, long magic) {
    fileSystems.put(Path.of(path), new StatfsMagic(magic));
    return this;
  }

  ScriptedHostToolFacts unreadable(String path) {
    heads.remove(Path.of(path));
    return this;
  }

  ScriptedHostToolFacts failingToRead(String path, String reason) {
    failing.put(Path.of(path), reason);
    return this;
  }

  ScriptedHostToolFacts writableVolume(String path) {
    readOnly.put(Path.of(path), false);
    return this;
  }

  @Override
  public Optional<HostToolEntry> entry(Path path) {
    return Optional.ofNullable(entries.get(path));
  }

  @Override
  public StatfsMagic fileSystem(Path path) {
    for (Path at = path; at != null; at = at.getParent()) {
      StatfsMagic fileSystem = fileSystems.get(at);
      if (fileSystem != null) {
        return fileSystem;
      }
    }
    return new StatfsMagic(EXT4);
  }

  @Override
  public boolean onTheReadOnlyRootStore(Path path) {
    return readOnly.getOrDefault(path, true);
  }

  @Override
  public byte[] head(Path path, int bytes) throws IOException {
    if (failing.containsKey(path)) {
      throw new java.nio.file.FileSystemException(path.toString(), null, failing.get(path));
    }
    byte[] head = heads.get(path);
    if (head == null) {
      throw new java.nio.file.AccessDeniedException(path.toString());
    }
    return head.length <= bytes ? head : java.util.Arrays.copyOf(head, bytes);
  }
}
