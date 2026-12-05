package dev.marcinromanowski.warden.kernelguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KernelEnvironmentTest {

  private static final Map<String, String> NO_RUNNER = Map.of();
  private static final Optional<GuestMarker> NO_MARKER = Optional.empty();

  @TempDir
  Path root;

  private static GuestMarker marker(boolean regularFile, int ownerUid, int mode, String content) {
    return new GuestMarker(regularFile, ownerUid, mode, content);
  }

  @Test
  void permitsAGitHubHostedRunner() {
    assertThat(KernelEnvironment.permitsKernelWork(
        root,
        Map.of("GITHUB_ACTIONS", "true", "RUNNER_ENVIRONMENT", "github-hosted")
    )).isTrue();
  }

  @Test
  void refusesASelfHostedRunner() {
    assertThat(KernelEnvironment.permitsKernelWork(
        root,
        Map.of("GITHUB_ACTIONS", "true", "RUNNER_ENVIRONMENT", "self-hosted")
    )).isFalse();
  }

  @Test
  void refusesGitHubActionsWithoutARunnerEnvironment() {
    assertThat(KernelEnvironment.permitsKernelWork(root, Map.of("GITHUB_ACTIONS", "true"))).isFalse();
  }

  @Test
  void refusesARunnerEnvironmentOutsideGitHubActions() {
    assertThat(KernelEnvironment.permitsKernelWork(root, Map.of("RUNNER_ENVIRONMENT", "github-hosted"))).isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"TRUE", "1", "true ", ""})
  void refusesAnyOtherSpellingOfGitHubActions(String spelling) {
    assertThat(KernelEnvironment.permitsKernelWork(
        root,
        Map.of("GITHUB_ACTIONS", spelling, "RUNNER_ENVIRONMENT", "github-hosted")
    )).isFalse();
  }

  @Test
  void refusesAMachineWithNeitherAMarkerNorARunner() {
    assertThat(KernelEnvironment.permitsKernelWork(root, NO_RUNNER)).isFalse();
  }

  @Test
  void permitsAGuestWhoseMarkerRootWroteWithTheToken() {
    assertThat(KernelEnvironment.permits(
        Optional.of(marker(true, 0, 0644, KernelEnvironment.TOKEN)),
        NO_RUNNER
    )).isTrue();
  }

  @Test
  void permitsAMarkerWhoseModeCarriesItsFileTypeBits() {
    assertThat(KernelEnvironment.permits(
        Optional.of(marker(true, 0, 0100644, KernelEnvironment.TOKEN)),
        NO_RUNNER
    )).isTrue();
  }

  @ParameterizedTest
  @ValueSource(ints = {0104644, 0102644, 0101644})
  void refusesARegularFileMarkerWithASpecialBitSet(int mode) {
    assertThat(KernelEnvironment.permits(Optional.of(marker(true, 0, mode, KernelEnvironment.TOKEN)), NO_RUNNER))
        .isFalse();
  }

  @Test
  void namesTheProcessStartPropertyAndItsRefusingValue() {
    assertThat(KernelEnvironment.PROCESS_START_PROPERTY).isEqualTo("warden.processStart");
    assertThat(KernelEnvironment.REFUSE_PROCESS_START).isEqualTo("refuse");
  }

  @Test
  void refusesAMarkerAnotherUserOwns() {
    assertThat(KernelEnvironment.permits(
        Optional.of(marker(true, 501, 0644, KernelEnvironment.TOKEN)),
        NO_RUNNER
    )).isFalse();
  }

  @ParameterizedTest
  @ValueSource(ints = {0664, 0666, 0600, 0755, 0444, 04644, 01644})
  void refusesAMarkerOfAnyOtherMode(int mode) {
    assertThat(KernelEnvironment.permits(
        Optional.of(marker(true, 0, mode, KernelEnvironment.TOKEN)),
        NO_RUNNER
    )).isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "warden-kernel-guest-1", "warden-kernel-guest-1\n\n", " warden-kernel-guest-1\n",
      "warden-kernel-guest-2\n", "WARDEN-KERNEL-GUEST-1\n"})
  void refusesAMarkerHoldingAnythingButTheToken(String content) {
    assertThat(KernelEnvironment.permits(Optional.of(marker(true, 0, 0644, content)), NO_RUNNER)).isFalse();
  }

  @Test
  void refusesAMarkerThatIsNotARegularFile() {
    assertThat(KernelEnvironment.permits(
        Optional.of(marker(false, 0, 0644, KernelEnvironment.TOKEN)),
        NO_RUNNER
    )).isFalse();
  }

  @Test
  void refusesWhereNoMarkerExists() {
    assertThat(KernelEnvironment.permits(NO_MARKER, NO_RUNNER)).isFalse();
  }

  @Test
  void refusesAMarkerThisUserWroteThoughItsModeAndTokenAreRight() throws IOException {
    Path marker = Files.createDirectories(root.resolve("etc"))
        .resolve("warden-guest");
    Files.writeString(marker, KernelEnvironment.TOKEN);
    Files.setPosixFilePermissions(marker, PosixFilePermissions.fromString("rw-r--r--"));

    assertThat(GuestMarker.readFrom(root)).hasValueSatisfying(read -> assertThat(read.content())
        .isEqualTo(KernelEnvironment.TOKEN));
    assertThat(KernelEnvironment.permitsKernelWork(root, NO_RUNNER)).isFalse();
  }
}
