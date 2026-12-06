package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;

final class PayloadLoader {

  static final String DIGESTS = "payload-loader.sha256";
  static final String TERMINAL_ROLE = "--terminal";
  static final Map<String, String> BINARY_FOR_ARCH = Map.of(
      "amd64", "payload-loader-x86_64",
      "aarch64", "payload-loader-aarch64"
  );

  private static final int MACHINE_END = 20;
  private static final int CLASS_OFFSET = 4;
  private static final int DATA_OFFSET = 5;
  private static final int MACHINE_OFFSET = 18;
  private static final byte[] ELF = {0x7F, 'E', 'L', 'F'};

  private final String name;
  private final byte[] bytes;
  private final String digest;

  PayloadLoader(String name, byte[] bytes, String digest) {
    this.name = Preconditions.nonNull(name, "name");
    this.bytes = Preconditions.nonNull(bytes, "bytes")
        .clone();
    this.digest = Preconditions.nonNull(digest, "digest");
  }

  static PayloadLoader forThisMachine() {
    return forArch(System.getProperty("os.arch"));
  }

  static PayloadLoader forArch(String arch) {
    String name = BINARY_FOR_ARCH.get(arch);
    if (name == null) {
      throw new SandboxEstablishmentException("This JVM runs on os.arch " + arch + ", and warden carries a payload loader only for "
          + String.join(" and ", BINARY_FOR_ARCH.keySet()
          .stream()
          .sorted()
          .toList()) + ", so no sandbox is launched");
    }
    return new PayloadLoader(name, resource(name), digestOf(name));
  }

  String name() {
    return name;
  }

  byte[] bytes() {
    return bytes.clone();
  }

  PayloadLoader requiredToMatch(Path bwrapExecutable) {
    String own = machineOf(bytes);
    String outer;
    try (InputStream executable = Files.newInputStream(bwrapExecutable)) {
      outer = machineOf(executable.readNBytes(MACHINE_END));
    } catch (IOException unreadable) {
      throw new SandboxEstablishmentException("Could not read " + bwrapExecutable + ", so warden cannot tell whether its payload loader "
          + name + " runs where bwrap does, and no sandbox is launched", unreadable);
    }
    if (!own.equals(outer)) {
      throw new SandboxEstablishmentException("warden's payload loader " + name + " is " + own + " and " + bwrapExecutable + " is " + outer
          + ", so this kernel may not run the loader and no sandbox is launched");
    }
    return this;
  }

  private static String machineOf(byte[] head) {
    if (head.length < MACHINE_END || !Arrays.equals(head, 0, ELF.length, ELF, 0, ELF.length)) {
      return "no ELF file";
    }
    int machine = (head[MACHINE_OFFSET] & 0xFF) | (head[MACHINE_OFFSET + 1] & 0xFF) << 8;
    return "ELF class " + head[CLASS_OFFSET] + ", data " + head[DATA_OFFSET] + ", machine " + machine;
  }

  Path copyTo(Path destination) {
    try {
      Files.write(destination, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
      Files.setPosixFilePermissions(destination, PosixFilePermissions.fromString("r-xr-x---"));
      String copied = sha256(Files.readAllBytes(destination));
      if (!copied.equals(digest)) {
        throw new SandboxEstablishmentException("The session's copy of the payload loader " + name + " has sha256 " + copied
            + " where warden was built with " + digest + ", so no sandbox is launched");
      }
      return destination;
    } catch (IOException failed) {
      throw new SandboxEstablishmentException("Failed to create the session's copy of the payload loader " + name, failed);
    }
  }

  static String sha256(byte[] content) {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256")
              .digest(content));
    } catch (NoSuchAlgorithmException absent) {
      throw new IllegalStateException("SHA-256 is not available on this JVM", absent);
    }
  }

  private static byte[] resource(String name) {
    try (InputStream binary = PayloadLoader.class.getResourceAsStream(name)) {
      if (binary == null) {
        throw new SandboxEstablishmentException("This warden-core holds no payload loader " + name + ", so no sandbox is launched");
      }
      return binary.readAllBytes();
    } catch (IOException unreadable) {
      throw new SandboxEstablishmentException("Could not read the payload loader " + name + " from warden-core", unreadable);
    }
  }

  private static String digestOf(String name) {
    String digests = new String(resource(DIGESTS), StandardCharsets.US_ASCII);
    Optional<String> digest = digests.lines()
        .map(line -> line.split(" +"))
        .filter(fields -> fields.length == 2 && fields[1].equals(name))
        .map(fields -> fields[0])
        .findFirst();
    return digest.orElseThrow(() -> new SandboxEstablishmentException("This warden-core names no sha256 for its payload loader " + name
        + ", so no sandbox is launched"));
  }
}
