package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class PolicyHalvesTest {

  private static final String REASON = "reason";
  private static final int LONGEST_PATH = 4095;
  private static final int LONGEST_NAME = 255;
  private static final long SMALL_STACK_BYTES = 256 * 1024;

  @Test
  void writesEachDecisionIntoTheHalvesItBelongsTo() {
    PolicyHalves policy = new PolicyHalves();
    policy.include(PolicyHalves.BASE_ABSTRACTION);
    policy.network();
    policy.signalPeer("a//&b");
    policy.ownGrant("/bin/**", "rix");
    policy.ownDeny("/root/.Private/", "rwlmx");
    policy.rule(PolicyDecision.ALLOW, "/w/**", "rwk", REASON);
    policy.rule(PolicyDecision.EXCEPTION, "/w/.env", "r", REASON);
    policy.rule(PolicyDecision.DENY, "/**/.env", "r", REASON);
    policy.rule(PolicyDecision.LOCK, "/w/", "w", REASON);

    assertThat(policy.grants()
        .lines())
        .containsExactly(
            "  #include <abstractions/base>",
            "  network,",
            "  signal peer=a//&b,",
            "  /bin/** rix,",
            "  deny /root/.Private/ rwlmx,",
            "  allow /w/** rwk, # reason",
            "  priority=1 allow /w/.env r, # reason"
        );
    assertThat(policy.denies()
        .lines())
        .containsExactly(
            "  priority=1 allow /w/.env r, # reason",
            "  deny /**/.env r, # reason",
            "  priority=2 deny /w/ w, # reason"
        );
    assertThat(policy.text())
        .isEqualTo(policy.denies() + "# warden-policy-grants\n" + policy.grants());
  }

  @ParameterizedTest
  @ValueSource(strings = {"px", "pix", "Px", "ux", "cx", "x", "rwx", "rl", "a", "", "r w", "r,\n  /** r"})
  void refusesTheGrantWhoseLettersItDoesNotKnow(String permissions) {
    PolicyHalves policy = new PolicyHalves();

    assertThatThrownBy(() -> policy.rule(PolicyDecision.ALLOW, "/w", permissions, REASON))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> policy.rule(PolicyDecision.EXCEPTION, "/w", permissions, REASON))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> policy.ownGrant("/w", permissions))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(policy.grants() + policy.denies())
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"ix", "pix", "a", "", "r,\n  allow /** r"})
  void refusesTheDenyWhoseLettersItDoesNotKnow(String permissions) {
    PolicyHalves policy = new PolicyHalves();

    assertThatThrownBy(() -> policy.rule(PolicyDecision.DENY, "/w", permissions, REASON))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> policy.ownDeny("/w", permissions))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(policy.grants() + policy.denies())
        .isEmpty();
  }

  @ParameterizedTest
  @EnumSource(PolicyDecision.class)
  void refusesWhatIsNoSinglePath(PolicyDecision decision) {
    PolicyHalves policy = new PolicyHalves();

    assertThat(Stream.of("", "w", "deny /w", "owner /w", "/a b", "/a,", "/a\n/b", "/{a,b}", "/@{HOME}", "/a#", "/a\"", "/a\\w"))
        .allSatisfy(path -> assertThatThrownBy(() -> policy.rule(decision, path, "r", REASON))
            .isInstanceOf(IllegalArgumentException.class));
    assertThat(policy.grants() + policy.denies())
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(chars = {'a', '~'})
  void longestPathTheKernelTakesIsRenderedOnSmallStack(char character) throws InterruptedException {
    String name = "/" + String.valueOf(character)
        .repeat(LONGEST_NAME);
    String path = name.repeat(LONGEST_PATH / LONGEST_NAME + 1)
        .substring(0, LONGEST_PATH);
    List<FilesystemRule> rules = List.of(FilesystemRule.allow(RulePath.literal(path), REASON, AccessKind.READ));
    AtomicReference<String> rendered = new AtomicReference<>();
    AtomicReference<Throwable> thrown = new AtomicReference<>();
    Thread small = new Thread(null, () -> thrown.set(catchThrowable(() -> rendered.set(AppArmorProfileGenerator.generate("long", rules)))),
        "small-stack", SMALL_STACK_BYTES);

    small.start();
    small.join();

    assertThat(thrown.get())
        .isNull();
    assertThat(rendered.get())
        .contains("  allow " + AppArmorPathEscaping.escapeLiteralPath(path) + " r, # " + REASON);
  }

  @ParameterizedTest
  @MethodSource("operationsNoRendererAsksFor")
  void refusesTheIncludeAndThePeerItDoesNotKnow(Consumer<PolicyHalves> operation) {
    PolicyHalves policy = new PolicyHalves();

    assertThatThrownBy(() -> operation.accept(policy))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(policy.grants() + policy.denies())
        .isEmpty();
  }

  static Stream<Consumer<PolicyHalves>> operationsNoRendererAsksFor() {
    return Stream.of(
        policy -> policy.include("abstractions/nameservice"),
        policy -> policy.include("abstractions/base>\n  #include <abstractions/nameservice"),
        policy -> policy.signalPeer(""),
        policy -> policy.signalPeer("a,\n  signal"),
        policy -> policy.signalPeer("@{profile_name}")
    );
  }
}
