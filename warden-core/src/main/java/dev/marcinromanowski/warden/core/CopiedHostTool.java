package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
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
import java.util.OptionalInt;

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
      throw new SandboxHostNotReadyException("The host tool " + tool + " at " + source + " is refused: the bytes warden copied do"
          + " not have the sha256 " + expectedSha256 + " the embedder gave. Never take a new sha256 over without knowing where the change"
          + " comes from: a program of an earlier session that could write there may have written the file. Install the tool again from"
          + " its source. Nothing was started", null, SandboxHostNotReadyReason.HOST_TOOL_CHANGED, source, OptionalInt.empty(),
          OptionalInt.empty());
    }
    try {
      Files.setPosixFilePermissions(destination, PosixFilePermissions.fromString("r-xr-x---"));
    } catch (IOException failed) {
      throw new SandboxEstablishmentException("Failed to make the session's copy of " + tool + " executable", failed);
    }
    return destination;
  }
}
