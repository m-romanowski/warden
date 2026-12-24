package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxTimeoutsTest {

  @Test
  void defaultsCarryEveryWaitTheSandboxCanMake() {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();

    assertThat(timeouts.privilegedCommand())
        .isEqualTo(SandboxTimeouts.DEFAULT_PRIVILEGED_COMMAND);
    assertThat(timeouts.privilegedOutputDrain())
        .isEqualTo(SandboxTimeouts.DEFAULT_PRIVILEGED_OUTPUT_DRAIN);
    assertThat(timeouts.gracefulShutdown())
        .isEqualTo(SandboxTimeouts.DEFAULT_GRACEFUL_SHUTDOWN);
    assertThat(timeouts.controlPlaneRelayDrain())
        .isEqualTo(SandboxTimeouts.DEFAULT_CONTROL_PLANE_RELAY_DRAIN);
    assertThat(timeouts.macOsProfileCheck())
        .isEqualTo(SandboxTimeouts.DEFAULT_MAC_OS_PROFILE_CHECK);
  }

  @Test
  void bindGuardDefaultsAreTheStatedNumbers() {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();

    assertThat(timeouts.bindGuardPollInterval())
        .isEqualTo(Duration.ofMillis(500));
    assertThat(timeouts.bindGuardQueryTimeout())
        .isEqualTo(Duration.ofSeconds(3));
    assertThat(timeouts.bindGuardBlindLimit())
        .isEqualTo(Duration.ofSeconds(15));
    assertThat(timeouts.bindGuardLastUserWait())
        .isEqualTo(Duration.ofMillis(250));
    assertThat(timeouts.bindGuardStillListeningWait())
        .isEqualTo(Duration.ofMillis(300));
  }

  @Test
  void closeWaitLeftUnsetIsCountedFromTheDestroyToTheThirdQuerysDeadlineAndRisesWithEachOfItsWaits() {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();

    assertThat(timeouts.effectiveBindGuardCloseWait())
        .isEqualTo(Duration.ofMillis(300 + 3000 + 200));
    assertThat(timeouts.withBindGuardQueryTimeout(Duration.ofSeconds(10))
        .effectiveBindGuardCloseWait())
        .isEqualTo(Duration.ofMillis(300 + 10_000 + 200));
    assertThat(timeouts.withBindGuardStillListeningWait(Duration.ofSeconds(1))
        .effectiveBindGuardCloseWait())
        .isEqualTo(Duration.ofMillis(1000 + 3000 + 200));
    assertThat(timeouts.withBindGuardLastUserWait(Duration.ofSeconds(5))
        .effectiveBindGuardCloseWait())
        .isEqualTo(timeouts.effectiveBindGuardCloseWait());
  }

  @Test
  void closeWaitSetByTheCallerIsUsedAsSetWhateverTheOtherWaits() {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withBindGuardCloseWait(Duration.ofSeconds(1))
        .withBindGuardQueryTimeout(Duration.ofSeconds(10))
        .withBindGuardLastUserWait(Duration.ofSeconds(5));

    assertThat(timeouts.effectiveBindGuardCloseWait())
        .isEqualTo(Duration.ofSeconds(1));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("everyTimeout")
  void everyTimeoutRefusesZeroAndNegativeByItsName(String name, BiFunction<SandboxTimeouts, Duration, SandboxTimeouts> with) {
    assertThatThrownBy(() -> with.apply(SandboxTimeouts.defaults(), Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(name + " must be positive");
    assertThatThrownBy(() -> with.apply(SandboxTimeouts.defaults(), Duration.ofNanos(-1)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(name + " must be positive");
    assertThatThrownBy(() -> with.apply(SandboxTimeouts.defaults(), null))
        .isInstanceOf(NullPointerException.class);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("everyTimeout")
  void everyTimeoutRefusesValueAboveTheMaximumByItsName(String name, BiFunction<SandboxTimeouts, Duration, SandboxTimeouts> with) {
    assertThatThrownBy(() -> with.apply(SandboxTimeouts.defaults(), SandboxTimeouts.MAXIMUM.plusNanos(1)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(name + " must be at most PT240000H");
    assertThatThrownBy(() -> with.apply(SandboxTimeouts.defaults(), Duration.ofSeconds(Long.MAX_VALUE)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(name + " must be at most PT240000H");
  }

  @Test
  void everyTimeoutAtTheMaximumLeavesTheDerivedCloseWaitAndEveryDeadlineInsideLongOfNanoseconds() {
    Duration most = SandboxTimeouts.MAXIMUM;
    SandboxTimeouts longest = SandboxTimeouts.defaults()
        .withPrivilegedCommand(most)
        .withPrivilegedOutputDrain(most)
        .withGracefulShutdown(most)
        .withControlPlaneRelayDrain(most)
        .withBindGuardPollInterval(most)
        .withBindGuardQueryTimeout(most)
        .withBindGuardBlindLimit(most)
        .withBindGuardLastUserWait(most)
        .withBindGuardStillListeningWait(most);

    assertThatCode(() -> Math.addExact(System.nanoTime(), longest.effectiveBindGuardCloseWait()
        .toNanos()))
        .doesNotThrowAnyException();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("everyTimeout")
  void everyTimeoutTakesItsSmallestValueAndLeavesTheOthersAlone(
      String name,
      BiFunction<SandboxTimeouts, Duration, SandboxTimeouts> with
  ) {
    Duration least = name.equals("privilegedCommand") ? SandboxTimeouts.MINIMUM_PRIVILEGED_COMMAND : Duration.ofNanos(1);
    SandboxTimeouts changed = with.apply(SandboxTimeouts.defaults(), least);
    String smallest = name + "=(Optional\\[" + Pattern.quote(least.toString()) + "\\]|" + Pattern.quote(least.toString()) + ")";

    assertThat(changed.toString())
        .containsPattern(smallest);
    assertThat(changed.toString()
        .replaceFirst(smallest, ""))
        .isEqualTo(SandboxTimeouts.defaults()
            .toString()
            .replaceFirst(name + "=(Optional\\.empty|[^,\\]]+)", ""));
  }

  static Stream<Arguments> everyTimeout() {
    return Stream.of(
        Arguments.of("privilegedCommand", (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withPrivilegedCommand),
        Arguments.of("privilegedOutputDrain",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withPrivilegedOutputDrain),
        Arguments.of("gracefulShutdown", (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withGracefulShutdown),
        Arguments.of("controlPlaneRelayDrain",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withControlPlaneRelayDrain),
        Arguments.of("bindGuardPollInterval",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withBindGuardPollInterval),
        Arguments.of("bindGuardQueryTimeout",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withBindGuardQueryTimeout),
        Arguments.of("bindGuardBlindLimit",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withBindGuardBlindLimit),
        Arguments.of("bindGuardLastUserWait",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withBindGuardLastUserWait),
        Arguments.of("bindGuardStillListeningWait",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withBindGuardStillListeningWait),
        Arguments.of("bindGuardCloseWait",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withBindGuardCloseWait),
        Arguments.of("macOsProfileCheck", (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withMacOsProfileCheck)
    );
  }

  @Test
  void diagnosticsStallDefaultsToTenSeconds() {
    assertThat(SandboxTimeouts.defaults()
        .diagnosticsStall())
        .isEqualTo(Duration.ofSeconds(10))
        .isEqualTo(SandboxTimeouts.DEFAULT_DIAGNOSTICS_STALL);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("diagnosticsStallsOutsideTheRange")
  void diagnosticsStallOutsideItsRangeIsRefused(Duration bound) {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withDiagnosticsStall(bound))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("diagnosticsStall must be between PT1S and PT10M");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("diagnosticsStallsAtTheRangesEnds")
  void diagnosticsStallAtEitherEndOfItsRangeIsTakenAndLeavesTheOthersAlone(Duration bound) {
    SandboxTimeouts settled = SandboxTimeouts.defaults()
        .withDiagnosticsStall(bound);

    assertThat(settled.diagnosticsStall())
        .isEqualTo(bound);
    assertThat(settled.withDiagnosticsStall(SandboxTimeouts.DEFAULT_DIAGNOSTICS_STALL))
        .isEqualTo(SandboxTimeouts.defaults());
  }

  @Test
  void everyOtherSettingKeepsTheDiagnosticsStall() {
    SandboxTimeouts settled = SandboxTimeouts.defaults()
        .withDiagnosticsStall(Duration.ofSeconds(1));

    assertThat(everyTimeout().map(arguments -> ((BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) arguments.get()[1])
            .apply(settled, Duration.ofSeconds(2))
            .diagnosticsStall()))
        .containsOnly(Duration.ofSeconds(1));
    assertThat(settled.withPayloadStart(Duration.ofSeconds(2))
        .withSetupCeiling(Duration.ofMinutes(2))
        .diagnosticsStall())
        .isEqualTo(Duration.ofSeconds(1));
  }

  @Test
  void diagnosticsStallRefusesNull() {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withDiagnosticsStall(null))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("diagnosticsStall must not be null");
  }

  static Stream<Duration> diagnosticsStallsOutsideTheRange() {
    return Stream.of(Duration.ZERO, Duration.ofMillis(-1), Duration.ofSeconds(1)
        .minusNanos(1), Duration.ofMinutes(10)
        .plusNanos(1), SandboxTimeouts.MAXIMUM);
  }

  static Stream<Duration> diagnosticsStallsAtTheRangesEnds() {
    return Stream.of(Duration.ofSeconds(1), Duration.ofMinutes(10));
  }

  @Test
  void portKeeperTunablesDefaultToTwoSecondsFiftyMillisecondsAndTenSeconds() {
    SandboxTimeouts defaults = SandboxTimeouts.defaults();

    assertThat(defaults.portKeeperRelease())
        .isEqualTo(Duration.ofSeconds(2))
        .isEqualTo(SandboxTimeouts.DEFAULT_PORT_KEEPER_RELEASE);
    assertThat(defaults.portKeeperReleasePoll())
        .isEqualTo(Duration.ofMillis(50))
        .isEqualTo(SandboxTimeouts.DEFAULT_PORT_KEEPER_RELEASE_POLL);
    assertThat(defaults.portKeeperStart())
        .isEqualTo(Duration.ofSeconds(10))
        .isEqualTo(SandboxTimeouts.DEFAULT_PORT_KEEPER_START);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("portKeeperTunables")
  void portKeeperTunableAtEitherEndOfItsRangeIsTakenAndLeavesTheOthersAlone(String name,
      BiFunction<SandboxTimeouts, Duration, SandboxTimeouts> with, Function<SandboxTimeouts, Duration> read, Duration shortest,
      Duration longest) {
    for (Duration end : List.of(shortest, longest)) {
      SandboxTimeouts settled = with.apply(SandboxTimeouts.defaults(), end);

      assertThat(read.apply(settled))
          .isEqualTo(end);
      assertThat(with.apply(settled, read.apply(SandboxTimeouts.defaults())))
          .isEqualTo(SandboxTimeouts.defaults());
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("portKeeperTunables")
  void portKeeperTunableOutsideItsRangeIsRefusedByItsName(String name, BiFunction<SandboxTimeouts, Duration, SandboxTimeouts> with,
      Function<SandboxTimeouts, Duration> read, Duration shortest, Duration longest) {
    for (Duration outside : List.of(Duration.ZERO, shortest.minusNanos(1), longest.plusNanos(1), SandboxTimeouts.MAXIMUM)) {
      assertThatThrownBy(() -> with.apply(SandboxTimeouts.defaults(), outside))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage(name + " must be between " + shortest + " and " + longest);
    }
    assertThatThrownBy(() -> with.apply(SandboxTimeouts.defaults(), null))
        .isInstanceOf(NullPointerException.class)
        .hasMessage(name + " must not be null");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("portKeeperTunables")
  void everyOtherSettingKeepsThePortKeeperTunable(String name, BiFunction<SandboxTimeouts, Duration, SandboxTimeouts> with,
      Function<SandboxTimeouts, Duration> read, Duration shortest, Duration longest) {
    SandboxTimeouts settled = with.apply(SandboxTimeouts.defaults(), shortest);

    assertThat(everyTimeout().map(arguments -> read.apply(((BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) arguments
            .get()[1])
            .apply(settled, Duration.ofSeconds(2)))))
        .containsOnly(shortest);
    assertThat(read.apply(settled.withDiagnosticsStall(Duration.ofSeconds(2))
        .withPayloadStart(Duration.ofSeconds(2))
        .withSetupCeiling(Duration.ofMinutes(2))))
        .isEqualTo(shortest);
  }

  static Stream<Arguments> portKeeperTunables() {
    return Stream.of(
        Arguments.of("portKeeperRelease", (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withPortKeeperRelease,
            (Function<SandboxTimeouts, Duration>) SandboxTimeouts::portKeeperRelease, Duration.ofMillis(50), Duration.ofMinutes(10)),
        Arguments.of("portKeeperReleasePoll",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withPortKeeperReleasePoll,
            (Function<SandboxTimeouts, Duration>) SandboxTimeouts::portKeeperReleasePoll, Duration.ofMillis(5), Duration.ofMillis(500)),
        Arguments.of("portKeeperStart", (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withPortKeeperStart,
            (Function<SandboxTimeouts, Duration>) SandboxTimeouts::portKeeperStart, Duration.ofSeconds(1), Duration.ofMinutes(10)),
        Arguments.of("shutdownWait", (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withShutdownWait,
            (Function<SandboxTimeouts, Duration>) SandboxTimeouts::shutdownWait, Duration.ofSeconds(1), Duration.ofMinutes(2)),
        Arguments.of("sessionRootWait", (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withSessionRootWait,
            (Function<SandboxTimeouts, Duration>) SandboxTimeouts::sessionRootWait, Duration.ofSeconds(1), Duration.ofMinutes(10)),
        Arguments.of("abandonedSessionReclaim",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withAbandonedSessionReclaim,
            (Function<SandboxTimeouts, Duration>) SandboxTimeouts::abandonedSessionReclaim, Duration.ofSeconds(3), Duration.ofSeconds(30)),
        Arguments.of("controlPlanePairingWait",
            (BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) SandboxTimeouts::withControlPlanePairingWait,
            (Function<SandboxTimeouts, Duration>) SandboxTimeouts::controlPlanePairingWait, Duration.ofSeconds(1), Duration.ofMinutes(10))
    );
  }

  @Test
  void sessionRootWaitDefaultsToSixtySecondsAndAbandonedSessionReclaimToFiveSeconds() {
    SandboxTimeouts defaults = SandboxTimeouts.defaults();

    assertThat(defaults.sessionRootWait())
        .isEqualTo(Duration.ofSeconds(60))
        .isEqualTo(SandboxTimeouts.DEFAULT_SESSION_ROOT_WAIT);
    assertThat(defaults.abandonedSessionReclaim())
        .isEqualTo(Duration.ofSeconds(5))
        .isEqualTo(SandboxTimeouts.DEFAULT_GRACEFUL_SHUTDOWN)
        .isEqualTo(SandboxTimeouts.DEFAULT_ABANDONED_SESSION_RECLAIM);
  }

  @Test
  void controlPlanePairingWaitDefaultsToTenSecondsInsideOneSecondToTenMinutes() {
    assertThat(SandboxTimeouts.defaults()
        .controlPlanePairingWait())
        .isEqualTo(Duration.ofSeconds(10))
        .isEqualTo(SandboxTimeouts.DEFAULT_CONTROL_PLANE_PAIRING_WAIT);
    assertThat(SandboxTimeouts.MINIMUM_CONTROL_PLANE_PAIRING_WAIT)
        .isEqualTo(Duration.ofSeconds(1));
    assertThat(SandboxTimeouts.MAXIMUM_CONTROL_PLANE_PAIRING_WAIT)
        .isEqualTo(Duration.ofMinutes(10));
  }

  @Test
  void shutdownWaitDefaultsToTenSecondsInsideOneSecondToTwoMinutes() {
    assertThat(SandboxTimeouts.defaults()
        .shutdownWait())
        .isEqualTo(Duration.ofSeconds(10))
        .isEqualTo(SandboxTimeouts.DEFAULT_SHUTDOWN_WAIT);
    assertThat(SandboxTimeouts.MINIMUM_SHUTDOWN_WAIT)
        .isEqualTo(Duration.ofSeconds(1));
    assertThat(SandboxTimeouts.MAXIMUM_SHUTDOWN_WAIT)
        .isEqualTo(Duration.ofMinutes(2));
  }

  @Test
  void payloadStartDefaultsToSixtyThreeSeconds() {
    assertThat(SandboxTimeouts.defaults()
        .payloadStart())
        .isEqualTo(Duration.ofSeconds(63))
        .isEqualTo(SandboxTimeouts.DEFAULT_PAYLOAD_START);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("payloadStartsOutsideTheRange")
  void payloadStartOutsideOneSecondToTenMinutesIsRefusedByItsName(Duration bound) {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withPayloadStart(bound))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("payloadStart must be between PT1S and PT10M");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("payloadStartsAtTheRangesEnds")
  void payloadStartAtEitherEndOfItsRangeIsTakenAndLeavesTheOthersAlone(Duration bound) {
    SandboxTimeouts settled = SandboxTimeouts.defaults()
        .withPayloadStart(bound);

    assertThat(settled.payloadStart())
        .isEqualTo(bound);
    assertThat(settled.withPayloadStart(SandboxTimeouts.DEFAULT_PAYLOAD_START))
        .isEqualTo(SandboxTimeouts.defaults());
  }

  @Test
  void everyOtherSettingKeepsThePayloadStart() {
    SandboxTimeouts settled = SandboxTimeouts.defaults()
        .withPayloadStart(Duration.ofSeconds(1));

    assertThat(everyTimeout().map(arguments -> ((BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) arguments.get()[1])
            .apply(settled, Duration.ofSeconds(2))
            .payloadStart()))
        .containsOnly(Duration.ofSeconds(1));
  }

  @Test
  void setupCeilingDefaultsToFifteenHundredFiftyFourSeconds() {
    assertThat(SandboxTimeouts.defaults()
        .setupCeiling())
        .isEqualTo(Duration.ofSeconds(1554))
        .isEqualTo(SandboxTimeouts.DEFAULT_SETUP_CEILING);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("setupCeilingsOutsideTheRange")
  void setupCeilingBelowThePayloadStartOrAboveOneDayIsRefusedByItsName(Duration ceiling) {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withSetupCeiling(ceiling))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("setupCeiling must be between PT1M3S and PT24H");
  }

  @Test
  void payloadStartAboveTheSetupCeilingIsRefusedByTheCeilingsName() {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withPayloadStart(Duration.ofSeconds(120))
        .withSetupCeiling(Duration.ofSeconds(120))
        .withPayloadStart(Duration.ofSeconds(121)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("setupCeiling must be between PT2M1S and PT24H");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("setupCeilingsAtTheRangesEnds")
  void setupCeilingAtEitherEndOfItsRangeIsTakenAndLeavesTheOthersAlone(Duration ceiling) {
    SandboxTimeouts settled = SandboxTimeouts.defaults()
        .withSetupCeiling(ceiling);

    assertThat(settled.setupCeiling())
        .isEqualTo(ceiling);
    assertThat(settled.withSetupCeiling(SandboxTimeouts.DEFAULT_SETUP_CEILING))
        .isEqualTo(SandboxTimeouts.defaults());
  }

  @Test
  void everyOtherSettingKeepsTheSetupCeiling() {
    SandboxTimeouts settled = SandboxTimeouts.defaults()
        .withSetupCeiling(Duration.ofHours(2));

    assertThat(everyTimeout().map(arguments -> ((BiFunction<SandboxTimeouts, Duration, SandboxTimeouts>) arguments.get()[1])
            .apply(settled, Duration.ofSeconds(2))
            .setupCeiling()))
        .containsOnly(Duration.ofHours(2));
    assertThat(settled.withPayloadStart(Duration.ofSeconds(1))
        .setupCeiling())
        .isEqualTo(Duration.ofHours(2));
  }

  static Stream<Duration> setupCeilingsOutsideTheRange() {
    return Stream.of(Duration.ofSeconds(63)
        .minusNanos(1), Duration.ofHours(24)
        .plusNanos(1), Duration.ZERO);
  }

  static Stream<Duration> setupCeilingsAtTheRangesEnds() {
    return Stream.of(Duration.ofSeconds(63), Duration.ofHours(24));
  }

  static Stream<Duration> payloadStartsOutsideTheRange() {
    return Stream.of(Duration.ZERO, Duration.ofMillis(-1), Duration.ofSeconds(1)
        .minusNanos(1), Duration.ofMinutes(10)
        .plusNanos(1), SandboxTimeouts.MAXIMUM);
  }

  static Stream<Duration> payloadStartsAtTheRangesEnds() {
    return Stream.of(Duration.ofSeconds(1), Duration.ofMinutes(10));
  }

  @Test
  void closeWaitComponentIsTheCallersSettingAndEmptyWhileDerived() {
    SandboxTimeouts derived = SandboxTimeouts.defaults();
    SandboxTimeouts set = derived.withBindGuardCloseWait(Duration.ofSeconds(1));

    assertThat(derived.bindGuardCloseWait())
        .isEmpty();
    assertThat(set.bindGuardCloseWait())
        .contains(Duration.ofSeconds(1));
    assertThat(set.withBindGuardQueryTimeout(Duration.ofSeconds(10))
        .effectiveBindGuardCloseWait())
        .isEqualTo(Duration.ofSeconds(1));
  }

  @Test
  void copyThroughTheAccessorsEqualsTheOriginal() {
    SandboxTimeouts defaults = SandboxTimeouts.defaults();

    assertThat(copiedThroughItsAccessors(defaults))
        .isEqualTo(defaults);
  }

  @Test
  void copyThroughTheAccessorsKeepsTheCloseWaitDerived() {
    SandboxTimeouts copy = copiedThroughItsAccessors(SandboxTimeouts.defaults());

    assertThat(copy.withBindGuardQueryTimeout(Duration.ofSeconds(10))
        .effectiveBindGuardCloseWait())
        .isEqualTo(SandboxTimeouts.defaults()
            .withBindGuardQueryTimeout(Duration.ofSeconds(10))
            .effectiveBindGuardCloseWait());
  }

  private static SandboxTimeouts copiedThroughItsAccessors(SandboxTimeouts timeouts) {
    return new SandboxTimeouts(
        timeouts.privilegedCommand(),
        timeouts.privilegedOutputDrain(),
        timeouts.gracefulShutdown(),
        timeouts.controlPlaneRelayDrain(),
        timeouts.bindGuardPollInterval(),
        timeouts.bindGuardQueryTimeout(),
        timeouts.bindGuardBlindLimit(),
        timeouts.bindGuardLastUserWait(),
        timeouts.bindGuardStillListeningWait(),
        timeouts.bindGuardCloseWait(),
        timeouts.payloadStart(),
        timeouts.setupCeiling(),
        timeouts.macOsProfileCheck(),
        timeouts.diagnosticsStall(),
        timeouts.portKeeperRelease(),
        timeouts.portKeeperReleasePoll(),
        timeouts.portKeeperStart(),
        timeouts.shutdownWait(),
        timeouts.sessionRootWait(),
        timeouts.abandonedSessionReclaim(),
        timeouts.controlPlanePairingWait()
    );
  }

  @Test
  void overridingOneLeavesTheOthersAtTheirDefaults() {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withPrivilegedCommand(Duration.ofMinutes(20));

    assertThat(timeouts.privilegedCommand())
        .isEqualTo(Duration.ofMinutes(20));
    assertThat(timeouts.gracefulShutdown())
        .isEqualTo(SandboxTimeouts.DEFAULT_GRACEFUL_SHUTDOWN);
  }

  @Test
  void privilegedCommandUnderOneSecondIsRefusedByItsNameWhereOneSecondIsTaken() {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withPrivilegedCommand(Duration.ofSeconds(1)
            .minusNanos(1)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("privilegedCommand must be at least PT1S");
    assertThat(SandboxTimeouts.defaults()
        .withPrivilegedCommand(Duration.ofSeconds(1))
        .privilegedCommand())
        .isEqualTo(Duration.ofSeconds(1));
  }

  @Test
  void privilegedCommandDefaultClearsMeasuredPolicyLoad() {
    assertThat(SandboxTimeouts.DEFAULT_PRIVILEGED_COMMAND)
        .isGreaterThan(Duration.ofSeconds(60));
  }

  @Test
  void rejectsTimeoutThatWouldNeverWait() {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("gracefulShutdown");
  }

  @Test
  void requestBuiltWithoutTimeoutsGetsTheDefaults() {
    SandboxLaunchRequest request = SandboxLaunchRequest.command("true")
        .logFile(new File("log.txt"))
        .sandboxRoot(Path.of("/tmp/warden-timeouts-test"))
        .build();

    assertThat(request.timeouts())
        .isEqualTo(SandboxTimeouts.defaults());
  }

  @Test
  void theProfileCheckHasItsOwnBoundIndependentOfLinuxRootHelpers() {
    Duration profileBound = Duration.ofMillis(37);
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withMacOsProfileCheck(profileBound)
        .withPrivilegedCommand(Duration.ofMinutes(9));

    assertThat(timeouts.macOsProfileCheck())
        .isEqualTo(profileBound);
    assertThat(timeouts.privilegedCommand())
        .isEqualTo(Duration.ofMinutes(9));
    assertThat(SandboxTimeouts.DEFAULT_MAC_OS_PROFILE_CHECK)
        .isEqualTo(Duration.ofSeconds(10));
  }

  @Test
  void changingAnyOtherWaitPreservesTheProfileCheckBound() {
    Duration bound = Duration.ofMillis(37);
    SandboxTimeouts original = SandboxTimeouts.defaults()
        .withMacOsProfileCheck(bound);
    List<SandboxTimeouts> changed = List.of(
        original.withPrivilegedCommand(Duration.ofSeconds(1)),
        original.withPrivilegedOutputDrain(Duration.ofSeconds(2)),
        original.withGracefulShutdown(Duration.ofSeconds(3)),
        original.withControlPlaneRelayDrain(Duration.ofSeconds(4)));

    assertThat(changed)
        .allSatisfy(value -> assertThat(value.macOsProfileCheck())
            .isEqualTo(bound));
  }

  @ParameterizedTest
  @ValueSource(longs = {0, -1})
  void theProfileCheckRejectsNonpositiveWaits(long millis) {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withMacOsProfileCheck(Duration.ofMillis(millis)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("macOsProfileCheck");
  }

  @Test
  void theProfileCheckRejectsAnAbsentWait() {
    assertThatThrownBy(() -> SandboxTimeouts.defaults()
        .withMacOsProfileCheck(null))
        .isInstanceOf(NullPointerException.class)
        .hasMessageContaining("macOsProfileCheck");
  }

  @Test
  void noTimeoutWaitsForaHeldControlPlanePort() {
    assertThat(Arrays.stream(SandboxTimeouts.class.getRecordComponents())
        .map(RecordComponent::getName))
        .doesNotContain("controlPlanePortWait");
    assertThat(Arrays.stream(SandboxTimeouts.class.getMethods())
        .map(Method::getName))
        .doesNotContain("controlPlanePortWait", "withControlPlanePortWait");
  }
}
