package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

final class CopiedHostTool {

  private CopiedHostTool() {
  }

  static Path copy(String tool, Path source, Path destination, String expectedSha256) {
    MessageDigest digest;
    try {
      digest = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException absent) {
      throw new IllegalStateException("SHA-256 is not available on this JVM", absent);
    }
    try (InputStream input = Files.newInputStream(source);
        OutputStream output = new DigestOutputStream(Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE), digest)) {
      input.transferTo(output);
    } catch (IOException failed) {
      throw new SandboxEstablishmentException("Failed to copy the host tool " + tool + " from " + source + " into the session", failed);
    }
    String copied = HexFormat.of()
        .formatHex(digest.digest());
    if (!copied.equals(expectedSha256)) {
      throw new SandboxEstablishmentException("The host tool " + tool + " at " + source + " is refused: the bytes warden copied have"
          + " sha256 " + copied + " and the embedder gave " + expectedSha256 + ". Nothing was started");
    }
    try {
      Files.setPosixFilePermissions(destination, PosixFilePermissions.fromString("r-xr-x---"));
    } catch (IOException failed) {
      throw new SandboxEstablishmentException("Failed to make the session's copy of " + tool + " executable", failed);
    }
    return destination;
  }
}
