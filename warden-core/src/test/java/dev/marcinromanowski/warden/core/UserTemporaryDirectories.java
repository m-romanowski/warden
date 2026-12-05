package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.condition.OS;

final class UserTemporaryDirectories {

  private static final Duration GETCONF_LIMIT = Duration.ofSeconds(10);

  private static Path elsewhere;
  private static SeatbeltFilePlace elsewherePlace;

  private UserTemporaryDirectories() {
  }

  static SeatbeltFilePlace filePlace() {
    if (!OS.MAC.isCurrentOs()) {
      return elsewherePlace();
    }
    return SeatbeltFilePlaces.OF_THIS_JVM.of(ofThisUser());
  }

  static LaunchingUser launchingUser() {
    return filePlace()
        .user();
  }

  static int launchingUid() {
    LaunchingUser user = launchingUser();
    return user.uid();
  }

  static Path ofThisUser() {
    if (!OS.MAC.isCurrentOs()) {
      return elsewhere();
    }
    return DarwinUserTemporaryDirectory.of(DarwinUserTemporaryDirectory.GETCONF, GETCONF_LIMIT, command -> {
      try {
        return TestProcesses.start(command);
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
    });
  }

  private static synchronized SeatbeltFilePlace elsewherePlace() {
    if (elsewherePlace == null) {
      try {
        Path owned = Files.createTempFile(elsewhere(), "owned-", "");
        Map<String, Object> attributes = Files.readAttributes(owned, "unix:uid,owner", LinkOption.NOFOLLOW_LINKS);
        Files.delete(owned);
        Path temporary = elsewhere();
        Path directory = temporary.getParent()
            .toRealPath();
        UserPrincipal owner = (UserPrincipal) attributes.get("owner");
        elsewherePlace = new SeatbeltFilePlace(directory, new LaunchingUser((int) attributes.get("uid"), owner));
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
    }
    return elsewherePlace;
  }

  private static synchronized Path elsewhere() {
    if (elsewhere == null) {
      try {
        elsewhere = Files.createTempDirectory("warden-row-temporary-");
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
      elsewhere.toFile()
          .deleteOnExit();
    }
    return elsewhere;
  }
}
