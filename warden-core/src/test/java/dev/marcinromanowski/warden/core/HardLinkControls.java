package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.assertj.core.api.SoftAssertions;

final class HardLinkControls {

  private static final int LINUX_EACCES = 13;

  private HardLinkControls() {
  }

  static void linkSucceedsOutsideTheProfile(SoftAssertions softly, Path file, Path directory) throws IOException {
    Path linked = directory.resolve("linked-outside-the-profile");
    List<DirectCallOutcome> outcomes = DirectCalls.madeOutside(List.of(
        new DirectCall("outside link", DirectOperation.LINK, file, linked),
        DirectCall.read("outside read", linked)
    ));
    Files.deleteIfExists(linked);
    softly.assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, true);
    softly.assertThat(outcomes)
        .extracting(DirectCallOutcome::bytes)
        .containsExactly("", Files.readString(file));
    softly.assertThat(Files.getAttribute(file, "unix:nlink"))
        .isEqualTo(1);
  }

  static void profileRefusedTheLink(SoftAssertions softly, DirectCallOutcome link) {
    softly.assertThat(link)
        .hasFieldOrPropertyWithValue("operation", DirectOperation.LINK)
        .hasFieldOrPropertyWithValue("succeeded", false)
        .hasFieldOrPropertyWithValue("errno", LINUX_EACCES);
  }
}
