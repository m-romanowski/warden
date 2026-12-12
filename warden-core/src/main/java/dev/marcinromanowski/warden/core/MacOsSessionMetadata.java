package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

record MacOsSessionMetadata(Path directory, MacOsSessionSignature signature, Optional<Path> profile,
    Optional<MacOsSessionRoot> root, boolean retired, int version, Optional<String> nonce, Optional<MacOsSessionPorts> ports,
    Optional<MacOsSessionBounds> bounds, Optional<MacOsKeeperRecord> keeper) {
  static final String FILE_NAME = "m-owner-v1";
  static final String CONTROL_DIRECTORY = "m-control";
  static final int RECORD_BYTES = 16_384;
  private static final String VERSION_1 = "warden-seatbelt-session-v1";
  private static final String VERSION_2 = "warden-seatbelt-session-v2";
  private static final int MAX_BYTES = RECORD_BYTES;
  private static final int HEADER_LINES_2 = 9;
  private static final String END = "end";
  private static final SecureRandom BITS = new SecureRandom();
  private static final HexFormat HEX = HexFormat.of();
  private static final Pattern NONCE = Pattern.compile("nonce ([0-9a-f]{32})");
  private static final Pattern PORTS = Pattern.compile("ports (?:pending|P ([1-9][0-9]{0,4}) L (none|[1-9][0-9]{0,4}))");
  private static final Pattern REAP = Pattern.compile("reap (0|[1-9][0-9]{0,17})");
  private static final Pattern BOUNDS = Pattern.compile("bounds (0|[1-9][0-9]{0,17}) (0|[1-9][0-9]{0,17})");
  private static final Pattern KEEPER = Pattern.compile("keeper (?:-|([1-9][0-9]{0,9}) (0|[1-9][0-9]{0,9}) ([1-9][0-9]{0,19})"
      + " (0|[1-9][0-9]{0,9}) ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))");

  static MacOsSessionMetadata create(Path directory, DirectoryAcl acl, MacOsSessionBounds bounds) throws IOException {
    List<Path> paths = new ArrayList<>();
    List<Integer> answers = new ArrayList<>();
    for (int index = 0; index < MacOsSessionSignature.BITS; index++) {
      Path path = MacOsSessionFile.create(directory.resolve("m-" + UUID.randomUUID()
          .toString()
          .replace("-", "")));
      paths.add(path);
      answers.add(BITS.nextBoolean() ? 1 : 0);
    }
    byte[] nonce = new byte[16];
    BITS.nextBytes(nonce);
    MacOsSessionMetadata metadata = new MacOsSessionMetadata(directory, new MacOsSessionSignature(paths, answers),
        Optional.empty(), Optional.empty(), false, 2, Optional.of(HEX.formatHex(nonce)), Optional.empty(), Optional.of(bounds),
        Optional.empty());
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
    return new MacOsSessionMetadata(directory, signature, Optional.of(path), root, retired, version, nonce, ports, bounds, keeper);
  }

  MacOsSessionMetadata withRoot(MacOsSessionRoot value) {
    return new MacOsSessionMetadata(directory, signature, profile, Optional.of(value), retired, version, nonce, ports, bounds,
        keeper);
  }

  MacOsSessionMetadata asRetired() {
    return new MacOsSessionMetadata(directory, signature, profile, root, true, version, nonce, ports, bounds, keeper);
  }

  MacOsSessionMetadata withPorts(MacOsSessionPorts value) {
    if (version == 1 || ports.isPresent()) {
      throw new IllegalStateException("the ports of macOS session " + directory.getFileName() + " are already recorded");
    }
    return new MacOsSessionMetadata(directory, signature, profile, root, retired, version, nonce, Optional.of(value), bounds,
        keeper);
  }

  MacOsSessionMetadata withKeeper(MacOsKeeperRecord value) {
    if (version == 1 || keeper.isPresent()) {
      throw new IllegalStateException("the keeper of macOS session " + directory.getFileName() + " is already recorded");
    }
    return new MacOsSessionMetadata(directory, signature, profile, root, retired, version, nonce, ports, bounds,
        Optional.of(value));
  }

  void write(MacOsSessionLease lease) throws IOException {
    if (version == 1) {
      writeVersion1(lease);
      return;
    }
    ByteBuffer data = ByteBuffer.wrap(image());
    long offset = 0;
    while (data.hasRemaining()) {
      offset += lease.channel()
          .write(data, offset);
    }
    lease.channel()
        .force(true);
  }

  byte[] image() {
    StringBuilder text = new StringBuilder(VERSION_2)
        .append('\n')
        .append(retired ? "retired" : "active")
        .append('\n')
        .append(profileLine())
        .append('\n')
        .append(rootRecord())
        .append('\n')
        .append("nonce ")
        .append(nonce.orElseThrow())
        .append('\n')
        .append(ports.map(known -> "ports P " + known.proxy() + " L " + (known.controlPlane()
                .isPresent() ? String.valueOf(known.controlPlane()
                .getAsInt()) : "none"))
            .orElse("ports pending"))
        .append('\n');
    MacOsSessionBounds known = bounds.orElseThrow();
    text.append("reap ")
        .append(known.reap()
            .toMillis())
        .append('\n')
        .append("bounds ")
        .append(known.gracefulClose()
            .toMillis())
        .append(' ')
        .append(known.hookClose()
            .toMillis())
        .append('\n')
        .append(keeper.map(held -> "keeper " + held.pid() + " " + Integer.toUnsignedString(held.uid()) + " "
                + Long.toUnsignedString(held.uniqueId()) + " " + Integer.toUnsignedString(held.pidVersion()) + " " + held.bootSession())
            .orElse("keeper -"))
        .append('\n');
    appendMarkers(text);
    text.append(END)
        .append('\n');
    byte[] encoded = text.toString()
        .getBytes(StandardCharsets.UTF_8);
    if (encoded.length > RECORD_BYTES) {
      throw refused("macOS session metadata exceeds its fixed length");
    }
    return Arrays.copyOf(encoded, RECORD_BYTES);
  }

  private void writeVersion1(MacOsSessionLease lease) throws IOException {
    StringBuilder text = new StringBuilder(VERSION_1)
        .append('\n')
        .append(retired ? "retired" : "active")
        .append('\n')
        .append(profileLine())
        .append('\n')
        .append(rootRecord())
        .append('\n');
    appendMarkers(text);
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

  private String profileLine() {
    return profile.map(Path::getFileName)
        .map(Path::toString)
        .orElse("-");
  }

  private String rootRecord() {
    return root.map(value -> value.pid() + " " + Integer.toUnsignedString(value.uid()) + " "
            + Long.toUnsignedString(value.uniqueId()) + " " + value.bootSession())
        .orElse("-");
  }

  private void appendMarkers(StringBuilder text) {
    for (int index = 0; index < MacOsSessionSignature.BITS; index++) {
      text.append(signature.answers()
              .get(index))
          .append(' ')
          .append(signature.paths()
              .get(index)
              .getFileName())
          .append('\n');
    }
  }

  static MacOsSessionMetadata read(Path directory, MacOsSessionLease lease, DirectoryAcl acl) throws IOException {
    MacOsSessionFile.verifyAttributes(lease.path(), false);
    long size = lease.channel()
        .size();
    if (size < 1 || size > MAX_BYTES) {
      throw refused("Invalid macOS session metadata size");
    }
    ByteBuffer data = ByteBuffer.allocate(Math.toIntExact(size));
    while (data.hasRemaining()) {
      if (lease.channel()
          .read(data, data.position()) < 0) {
        throw refused("Truncated macOS session metadata");
      }
    }
    return decode(directory, data.array(), acl);
  }

  static MacOsSessionMetadata decode(Path directory, byte[] bytes, DirectoryAcl acl) throws IOException {
    String text = new String(bytes, StandardCharsets.UTF_8);
    if (text.startsWith(VERSION_2 + "\n")) {
      return decodeVersion2(directory, bytes, acl);
    }
    return decodeVersion1(directory, text.lines()
        .toList(), acl);
  }

  private static MacOsSessionMetadata decodeVersion1(Path directory, List<String> lines, DirectoryAcl acl) throws IOException {
    if (lines.size() != 4 + MacOsSessionSignature.BITS || !lines.getFirst()
        .equals(VERSION_1) || !state(lines.get(1))) {
      throw refused("Invalid macOS session metadata header");
    }
    MacOsSessionMetadata metadata = new MacOsSessionMetadata(directory, markers(directory, lines.subList(4, lines.size())),
        Optional.empty(), decodeRoot(lines.get(3)), lines.get(1)
            .equals("retired"), 1, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    return withProfileOf(metadata, lines.get(2), acl);
  }

  private static MacOsSessionMetadata decodeVersion2(Path directory, byte[] bytes, DirectoryAcl acl) throws IOException {
    if (bytes.length != RECORD_BYTES) {
      throw refused("Invalid macOS session metadata size");
    }
    int used = endOfText(bytes);
    for (int index = used; index < bytes.length; index++) {
      if (bytes[index] != 0) {
        throw refused("Invalid macOS session metadata padding");
      }
    }
    String text = new String(bytes, 0, used, StandardCharsets.UTF_8);
    List<String> lines = List.of(text.substring(0, text.length() - 1)
        .split("\n", -1));
    if (lines.size() != HEADER_LINES_2 + MacOsSessionSignature.BITS + 1 || !lines.getFirst()
        .equals(VERSION_2) || !state(lines.get(1)) || !lines.getLast()
        .equals(END)) {
      throw refused("Invalid macOS session metadata header");
    }
    String nonce = matched(NONCE, lines.get(4), "nonce")
        .group(1);
    MacOsSessionMetadata metadata = new MacOsSessionMetadata(directory, markers(directory, lines.subList(HEADER_LINES_2,
        lines.size() - 1)), Optional.empty(), decodeRoot(lines.get(3)), lines.get(1)
        .equals("retired"), 2, Optional.of(nonce), decodePorts(lines.get(5)), Optional.of(decodeBounds(lines.get(6),
        lines.get(7))), decodeKeeper(lines.get(8)));
    return withProfileOf(metadata, lines.get(2), acl);
  }

  private static int endOfText(byte[] bytes) {
    String endLine = "\n" + END + "\n";
    byte[] end = endLine.getBytes(StandardCharsets.UTF_8);
    for (int index = 0; index + end.length <= bytes.length; index++) {
      if (bytes[index] == 0) {
        break;
      }
      if (Arrays.equals(bytes, index, index + end.length, end, 0, end.length)) {
        return index + end.length;
      }
    }
    throw refused("Unterminated macOS session metadata");
  }

  private static boolean state(String line) {
    return line.equals("active") || line.equals("retired");
  }

  private static MacOsSessionSignature markers(Path directory, List<String> lines) {
    List<Path> paths = new ArrayList<>();
    List<Integer> answers = new ArrayList<>();
    for (String line : lines) {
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
    return new MacOsSessionSignature(paths, answers);
  }

  private static MacOsSessionMetadata withProfileOf(MacOsSessionMetadata decoded, String profileLine, DirectoryAcl acl)
      throws IOException {
    MacOsSessionMetadata metadata = profileLine.equals("-") ? decoded : decoded.withProfile(decoded.directory()
        .getParent()
        .resolve(profileLine));
    metadata.verifyFiles(acl);
    return metadata;
  }

  private static Matcher matched(Pattern pattern, String line, String name) {
    Matcher matcher = pattern.matcher(line);
    if (!matcher.matches()) {
      throw refused("Invalid macOS session " + name + " record");
    }
    return matcher;
  }

  private static Optional<MacOsSessionPorts> decodePorts(String line) {
    Matcher ports = matched(PORTS, line, "ports");
    if (ports.group(1) == null) {
      return Optional.empty();
    }
    try {
      return Optional.of(new MacOsSessionPorts(Integer.parseInt(ports.group(1)), ports.group(2)
          .equals("none") ? OptionalInt.empty() : OptionalInt.of(Integer.parseInt(ports.group(2)))));
    } catch (IllegalArgumentException outOfRange) {
      throw new SandboxEstablishmentException("Invalid macOS session ports record", outOfRange);
    }
  }

  private static MacOsSessionBounds decodeBounds(String reapLine, String boundsLine) {
    Matcher reap = matched(REAP, reapLine, "reap");
    Matcher bounds = matched(BOUNDS, boundsLine, "bounds");
    return new MacOsSessionBounds(Duration.ofMillis(Long.parseLong(reap.group(1))), Duration.ofMillis(Long.parseLong(
        bounds.group(1))), Duration.ofMillis(Long.parseLong(bounds.group(2))));
  }

  private static Optional<MacOsKeeperRecord> decodeKeeper(String line) {
    Matcher keeper = matched(KEEPER, line, "keeper");
    if (keeper.group(1) == null) {
      return Optional.empty();
    }
    try {
      long pid = Long.parseLong(keeper.group(1));
      long uid = Long.parseLong(keeper.group(2));
      long pidVersion = Long.parseLong(keeper.group(4));
      if (pid > Integer.MAX_VALUE || uid > 0xFFFF_FFFFL || pidVersion > 0xFFFF_FFFFL) {
        throw refused("Invalid macOS session keeper record");
      }
      return Optional.of(new MacOsKeeperRecord((int) pid, (int) uid, Long.parseUnsignedLong(keeper.group(3)), (int) pidVersion,
          UUID.fromString(keeper.group(5))));
    } catch (NumberFormatException outOfRange) {
      throw new SandboxEstablishmentException("Invalid macOS session keeper record", outOfRange);
    }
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
