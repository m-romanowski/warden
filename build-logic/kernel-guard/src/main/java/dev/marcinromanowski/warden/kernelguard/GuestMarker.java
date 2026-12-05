package dev.marcinromanowski.warden.kernelguard;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

record GuestMarker(boolean regularFile, int ownerUid, int mode, String content) {

  static Optional<GuestMarker> readFrom(Path fileSystemRoot) {
    Path marker = fileSystemRoot.resolve(KernelEnvironment.MARKER.substring(1));
    Map<String, Object> attributes;
    try {
      attributes = Files.readAttributes(marker, "unix:uid,mode", LinkOption.NOFOLLOW_LINKS);
    } catch (IOException | UnsupportedOperationException | IllegalArgumentException _) {
      return Optional.empty();
    }
    boolean regularFile = Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS);
    return Optional.of(new GuestMarker(
        regularFile,
        (Integer) attributes.get("uid"),
        (Integer) attributes.get("mode"),
        regularFile ? contentOf(marker) : ""
    ));
  }

  private static String contentOf(Path marker) {
    try (InputStream in = Files.newInputStream(marker, LinkOption.NOFOLLOW_LINKS)) {
      return new String(in.readNBytes(KernelEnvironment.TOKEN.length() + 1), StandardCharsets.UTF_8);
    } catch (IOException _) {
      return "";
    }
  }
}
