package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

record MacOsSessionMetadata(Path directory, MacOsSessionSignature signature, Optional<Path> profile,
    Optional<MacOsSessionRoot> root, boolean retired) {
  static final String FILE_NAME = "m-owner-v1";
  static final String CONTROL_DIRECTORY = "m-control";
  private static final String VERSION = "warden-seatbelt-session-v1";
  private static final int MAX_BYTES = 16_384;
  private static final SecureRandom BITS = new SecureRandom();

  static MacOsSessionMetadata create(Path directory, DirectoryAcl acl) throws IOException {
    List<Path> paths = new ArrayList<>();
    List<Integer> answers = new ArrayList<>();
    for (int index = 0; index < MacOsSessionSignature.BITS; index++) {
      Path path = MacOsSessionFile.create(directory.resolve("m-" + UUID.randomUUID()
          .toString()
          .replace("-", "")));
      paths.add(path);
      answers.add(BITS.nextBoolean() ? 1 : 0);
    }
    MacOsSessionMetadata metadata = new MacOsSessionMetadata(directory, new MacOsSessionSignature(paths, answers),
        Optional.empty(), Optional.empty(), false);
    metadata.verifyFiles(acl);
    return metadata;
  }

  String clauses() {
    String owner = "(literal " + SbplString.literal(directory.resolve(FILE_NAME)
        .toString()) + ")";
    String control = "(subpath " + SbplString.literal(directory.resolve(CONTROL_DIRECTORY)
        .toString()) + ")";
    return signature.clauses()
        + "(deny file-read-xattr file-write* file-ioctl file-link file-clone " + owner + " " + control + ")\n"
        + "(deny file-read-data (require-all (require-any " + owner + " " + control + ") (require-not (vnode-type DIRECTORY))))\n";
  }

  MacOsSessionMetadata withProfile(Path path) {
    if (!directory.getParent()
        .equals(path.getParent()) || !profileName(path.getFileName()
        .toString())) {
      throw refused("Session profile must stay in its verified parent");
    }
    return new MacOsSessionMetadata(directory, signature, Optional.of(path), root, retired);
  }

  MacOsSessionMetadata withRoot(MacOsSessionRoot value) {
    return new MacOsSessionMetadata(directory, signature, profile, Optional.of(value), retired);
  }

  MacOsSessionMetadata asRetired() {
    return new MacOsSessionMetadata(directory, signature, profile, root, true);
  }

  void write(MacOsSessionLease lease) throws IOException {
    String profileName = profile.map(Path::getFileName)
        .map(Path::toString)
        .orElse("-");
    String rootRecord = root.map(value -> value.pid() + " " + Integer.toUnsignedString(value.uid()) + " "
        + Long.toUnsignedString(value.uniqueId()) + " " + value.bootSession())
            .orElse("-");
    StringBuilder text = new StringBuilder(VERSION)
        .append('\n')
        .append(retired ? "retired" : "active")
        .append('\n')
        .append(profileName)
            .append('\n')
            .append(rootRecord)
            .append('\n');
    for (int index = 0; index < MacOsSessionSignature.BITS; index++) {
      text.append(signature.answers()
          .get(index))
          .append(' ')
          .append(signature.paths()
          .get(index)
          .getFileName())
          .append('\n');
    }
    ByteBuffer data = StandardCharsets.UTF_8.encode(text.toString());
    lease.channel()
        .position(0);
    lease.channel()
        .truncate(0);
    while (data.hasRemaining()) {
      lease.channel()
          .write(data);
    }
    lease.channel()
        .force(true);
  }

  static MacOsSessionMetadata read(Path directory, MacOsSessionLease lease, DirectoryAcl acl) throws IOException {
    MacOsSessionFile.verifyAttributes(lease.path(), false);
    long size = lease.channel()
        .size();
    if (size < 1 || size > MAX_BYTES) {
      throw refused("Invalid macOS session metadata size");
    }
    ByteBuffer data = ByteBuffer.allocate(Math.toIntExact(size));
    lease.channel()
        .position(0);
    while (data.hasRemaining()) {
      if (lease.channel()
          .read(data) < 0) {
        throw refused("Truncated macOS session metadata");
      }
    }
    data.flip();
    List<String> lines = StandardCharsets.UTF_8.decode(data)
        .toString()
        .lines()
        .toList();
    return decode(directory, lines, acl);
  }

  private static MacOsSessionMetadata decode(Path directory, List<String> lines, DirectoryAcl acl) throws IOException {
    if (lines.size() != 4 + MacOsSessionSignature.BITS || !lines.getFirst()
        .equals(VERSION)
        || (!lines.get(1)
            .equals("active") && !lines.get(1)
            .equals("retired"))) {
      throw refused("Invalid macOS session metadata header");
    }
    List<Path> paths = new ArrayList<>();
    List<Integer> answers = new ArrayList<>();
    for (String line : lines.subList(4, lines.size())) {
      String[] fields = line.split(" ", -1);
      if (fields.length != 2 || !fields[0].matches("[01]") || !fields[1].matches("m-[0-9a-f]{32}")) {
        throw refused("Invalid macOS session marker record");
      }
      paths.add(directory.resolve(fields[1]));
      answers.add(Integer.parseInt(fields[0]));
    }
    if (new HashSet<>(paths)
        .size() != MacOsSessionSignature.BITS) {
      throw refused("Duplicate macOS session marker name");
    }
    MacOsSessionMetadata metadata = new MacOsSessionMetadata(directory, new MacOsSessionSignature(paths, answers),
        Optional.empty(), decodeRoot(lines.get(3)), lines.get(1)
            .equals("retired"));
    if (!lines.get(2)
        .equals("-")) {
      metadata = metadata.withProfile(directory.getParent()
          .resolve(lines.get(2)));
    }
    metadata.verifyFiles(acl);
    return metadata;
  }

  private static Optional<MacOsSessionRoot> decodeRoot(String text) {
    if (text.equals("-")) {
      return Optional.empty();
    }
    String[] fields = text.split(" ", -1);
    if (fields.length != 4) {
      throw refused("Invalid macOS session root record");
    }
    try {
      int pid = Integer.parseInt(fields[0]);
      int uid = Integer.parseUnsignedInt(fields[1]);
      long unique = Long.parseUnsignedLong(fields[2]);
      UUID boot = UUID.fromString(fields[3]);
      if (pid <= 0 || unique == 0 || !boot.toString()
          .equalsIgnoreCase(fields[3])) {
        throw refused("Invalid macOS session root identity");
      }
      return Optional.of(new MacOsSessionRoot(pid, uid, unique, boot));
    } catch (IllegalArgumentException failure) {
      throw new SandboxEstablishmentException("Invalid macOS session root identity", failure);
    }
  }

  void verifyFiles(DirectoryAcl acl) throws IOException {
    List<Path> protectedPaths = new ArrayList<>(List.of(directory.resolve(FILE_NAME)));
    if (!retired) {
      verifyMarkers();
      protectedPaths.addAll(signature.paths());
    }
    if (acl.hasEntries(protectedPaths)) {
      throw refused("macOS session ownership files must have no ACL entries");
    }
  }

  void verifyMarkers() throws IOException {
    for (Path path : signature.paths()) {
      MacOsSessionFile.verifyAttributes(path, true);
    }
  }

  boolean ownershipFile(Path path) {
    return path.equals(directory.resolve(FILE_NAME)) || signature.paths()
        .contains(path);
  }

  private static boolean profileName(String name) {
    return name.matches("warden-sandbox-profile-[0-9]+\\.sb");
  }

  private static SandboxEstablishmentException refused(String message) {
    return new SandboxEstablishmentException(message);
  }
}
