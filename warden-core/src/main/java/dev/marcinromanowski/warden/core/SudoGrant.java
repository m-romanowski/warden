package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.Function;
import java.util.regex.Pattern;

final class SudoGrant {

  static final List<String> QUESTION = List.of(AppArmorSessionPolicy.POLICY_HELPER.toString(), "load", "sudo-grant");
  static final Duration QUESTION_BOUND = Duration.ofSeconds(3);
  private static final int SUDO_REFUSED = 1;
  private static final Pattern REFUSAL = Pattern.compile("sudo(-rs)?: (a password|interactive authentication) is required"
      + "|(sudo(-rs)?: )?(Sorry, user \\S+ is not allowed to execute .+|\\S+ is not in the sudoers file.*"
      + "|I'm sorry \\S+\\. I'm afraid I can't do that)");

  private SudoGrant() {
  }

  static void requireLoaded(PrivilegedExit load, Path sudo, SandboxTimeouts timeouts, Function<List<String>, Process> starter) {
    if (load.code() != SUDO_REFUSED) {
      PrivilegedProcesses.requireSuccess(load);
      return;
    }
    SandboxEstablishmentException failure = load.failure();
    Optional<String> refusal = Optional.empty();
    try {
      refusal = refusalIn(PrivilegedProcesses.exitThroughInterrupts(sudo, QUESTION, "", ofTheQuestion(timeouts), starter));
    } catch (RuntimeException unanswered) {
      failure.addSuppressed(unanswered);
    }
    if (refusal.isPresent()) {
      throw new SandboxHostNotReadyException("sudo does not run " + AppArmorSessionPolicy.POLICY_HELPER + " for this user without a"
          + " password, so the session's policy was not loaded. The install step (see scripts/install-apparmor-policy.sh) grants it,"
          + " unless a later sudoers rule takes the grant back."
          + " sudo said: " + refusal.get(), failure, SandboxHostNotReadyReason.SUDO_GRANT_MISSING, AppArmorSessionPolicy.POLICY_HELPER,
          OptionalInt.empty(), OptionalInt.empty());
    }
    throw failure;
  }

  private static SandboxTimeouts ofTheQuestion(SandboxTimeouts timeouts) {
    return timeouts.privilegedCommand()
        .compareTo(QUESTION_BOUND) <= 0 ? timeouts : timeouts.withPrivilegedCommand(QUESTION_BOUND);
  }

  private static Optional<String> refusalIn(PrivilegedExit answer) {
    if (answer.code() != SUDO_REFUSED) {
      return Optional.empty();
    }
    return answer.output()
        .lines()
        .map(String::strip)
        .filter(line -> REFUSAL.matcher(line)
            .matches())
        .findFirst();
  }
}
