package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SudoGrantTest {

  private static final Path SUDO = Path.of("/opt/root-only/sudo");
  private static final SandboxTimeouts QUICK = SandboxTimeouts.defaults()
      .withPrivilegedCommand(Duration.ofSeconds(5));

  private final List<List<String>> asked = new ArrayList<>();

  @ParameterizedTest
  @ValueSource(strings = {"sudo: a password is required", "sudo: interactive authentication is required",
      "sudo-rs: interactive authentication is required", "Sorry, user bob is not allowed to execute '/x load y' as root on host.",
      "bob is not in the sudoers file.", "sudo: I'm sorry bob. I'm afraid I can't do that"})
  void loadThatFailedWithOneAndSudosOwnRefusalOfTheQuestionIsTheMissingGrantWithTheFailureAsItsCause(String refusal) {
    Throwable thrown = catchThrowable(() -> SudoGrant.requireLoaded(load(1), SUDO, QUICK, answering(1, refusal)));

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(List.of(notReady.reason(), notReady.path()))
            .containsExactly(SandboxHostNotReadyReason.SUDO_GRANT_MISSING, AppArmorSessionPolicy.POLICY_HELPER))
        .hasMessageContaining(refusal);
    assertThat(thrown.getCause())
        .hasMessageContaining("exit=1")
        .hasMessageContaining("output of the load");
    assertThat(asked)
        .containsExactly(List.of(SUDO.toString(), "-n", AppArmorSessionPolicy.POLICY_HELPER.toString(), "load", "sudo-grant"));
  }

  @ParameterizedTest
  @CsvSource({"64, session id must be 32 lowercase hex characters", "1, sudo: unable to open the audit log", "1, ''",
      "64, sudo: a password is required", "0, sudo: a password is required"})
  void answerThatIsNotSudosOwnRefusalKeepsTheFailureOfTheLoad(int code, String output) {
    Throwable thrown = catchThrowable(() -> SudoGrant.requireLoaded(load(1), SUDO, QUICK, answering(code, output)));

    assertThat(thrown)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("output of the load");
    assertThat(thrown.getSuppressed())
        .isEmpty();
    assertThat(asked)
        .hasSize(1);
  }

  @Test
  void questionThatEndsInNoAnswerKeepsTheFailureOfTheLoadAndIsSuppressedOntoIt() {
    SandboxTimeouts brief = QUICK.withPrivilegedCommand(SandboxTimeouts.MINIMUM_PRIVILEGED_COMMAND);

    Throwable thrown = catchThrowable(() -> SudoGrant.requireLoaded(load(1), SUDO, brief,
        command -> started(List.of("/bin/sleep", "60"))));

    assertThat(thrown)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("output of the load");
    assertThat(thrown.getSuppressed())
        .singleElement()
        .isInstanceOf(PrivilegedOutcomeUnknownException.class);
  }

  @Test
  void questionHasBoundOfItsOwnBelowTheOneOfTheLoad() {
    long before = System.nanoTime();

    Throwable thrown = catchThrowable(() -> SudoGrant.requireLoaded(load(1), SUDO, SandboxTimeouts.defaults(),
        command -> started(List.of("/bin/sleep", "60"))));
    Duration taken = Duration.ofNanos(System.nanoTime() - before);

    assertThat(thrown.getSuppressed())
        .singleElement()
        .isInstanceOf(PrivilegedOutcomeUnknownException.class);
    assertThat(taken)
        .isBetween(SudoGrant.QUESTION_BOUND, Duration.ofSeconds(30));
  }

  @Test
  void handingThePolicyOverAsksSudoOnceTheLoadEndedWithOne() {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of("0".repeat(32));

    Throwable thrown = catchThrowable(() -> AppArmorSessionPolicy.handOver("body", names, QUICK, SUDO, LoadedProfiles.ON_THIS_HOST,
        answering(1, "sudo: a password is required")));

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(notReady.reason())
            .isEqualTo(SandboxHostNotReadyReason.SUDO_GRANT_MISSING));
    assertThat(asked)
        .extracting(command -> command.get(4))
        .containsExactly(names.sessionId(), "sudo-grant");
  }

  @Test
  void sudoThatRefusesAndEndsBeforeThePolicyIsWrittenIsStillTheMissingGrant() throws IOException {
    OutputStream ofAnEndedCommand = OutputStream.nullOutputStream();
    ofAnEndedCommand.close();
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of("0".repeat(32));

    Throwable thrown = catchThrowable(() -> AppArmorSessionPolicy.handOver("body", names, QUICK, SUDO, LoadedProfiles.ON_THIS_HOST,
        command -> new AnsweringProcess(1, "sudo: a password is required", ofAnEndedCommand)));

    assertThat(thrown)
        .isInstanceOfSatisfying(SandboxHostNotReadyException.class, notReady -> assertThat(notReady.reason())
            .isEqualTo(SandboxHostNotReadyReason.SUDO_GRANT_MISSING));
    assertThat(thrown.getCause()
        .getSuppressed())
        .singleElement()
        .isInstanceOf(IOException.class);
  }

  @Test
  void loadThatPassedOrFailedWithAnotherExitAsksSudoNothing() {
    SudoGrant.requireLoaded(load(0), SUDO, QUICK, answering(1, "sudo: a password is required"));
    Throwable refused = catchThrowable(() -> SudoGrant.requireLoaded(load(73), SUDO, QUICK,
        answering(1, "sudo: a password is required")));

    assertThat(refused)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("exit=73");
    assertThat(asked)
        .isEmpty();
  }

  private static PrivilegedExit load(int code) {
    return new PrivilegedExit(List.of(SUDO.toString(), "-n", "load"), code, "output of the load", Optional.empty());
  }

  private Function<List<String>, Process> answering(int code, String output) {
    return command -> {
      asked.add(command);
      return new AnsweringProcess(code, output);
    };
  }

  private static Process started(List<String> command) {
    try {
      return TestProcesses.start(command);
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }
}
