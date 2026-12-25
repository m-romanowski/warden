package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.util.Set;
import java.util.regex.Pattern;

final class PolicyHalves {

  static final String GRANTS_MARKER = "# warden-policy-grants";
  static final String BASE_ABSTRACTION = "abstractions/base";
  static final String TRUST_STORE_ABSTRACTION = "abstractions/ssl_certs";

  private static final Set<String> ABSTRACTIONS = Set.of(BASE_ABSTRACTION, TRUST_STORE_ABSTRACTION);
  private static final Pattern PATH = Pattern.compile("/(?:[A-Za-z0-9/._*?-]|\\\\[0-7]{3})*+");
  private static final Pattern GRANTED = Pattern.compile("(?=.)[mrwk]*(?:ix)?");
  private static final Pattern DENIED = Pattern.compile("[mrwlkx]+");
  private static final Pattern LABEL = Pattern.compile("[^\\s,#{}]+");
  private static final String INCLUDE_KEYWORD = "include";

  private final StringBuilder grants = new StringBuilder();
  private final StringBuilder denies = new StringBuilder();

  void include(String abstraction) {
    if (!ABSTRACTIONS.contains(abstraction)) {
      throw new IllegalArgumentException("Not an abstraction the policy helper admits: " + abstraction);
    }
    grants.append("  #include <")
        .append(abstraction)
        .append(">\n");
  }

  void network() {
    grants.append("  network,\n");
  }

  void signalPeer(String label) {
    String line = "  signal peer=" + matching(LABEL, label, "a profile label") + ",\n";
    grants.append(line);
  }

  void ownGrant(String path, String permissions) {
    String line = "  " + pathAndPermissions(PolicyDecision.ALLOW, path, permissions) + ",\n";
    grants.append(line);
  }

  void ownDeny(String path, String permissions) {
    String line = "  " + PolicyDecision.DENY.spelling() + " " + pathAndPermissions(PolicyDecision.DENY, path, permissions) + ",\n";
    grants.append(line);
  }

  void rule(PolicyDecision decision, String path, String permissions, String reason) {
    String line = "  " + decision.spelling() + " " + pathAndPermissions(decision, path, permissions) + ", # " + inert(reason) + "\n";
    if (decision.permits()) {
      grants.append(line);
    }
    if (decision != PolicyDecision.ALLOW) {
      denies.append(line);
    }
  }

  String grants() {
    return grants.toString();
  }

  String denies() {
    return denies.toString();
  }

  String text() {
    return denies + GRANTS_MARKER + "\n" + grants;
  }

  private static String pathAndPermissions(PolicyDecision decision, String path, String permissions) {
    Pattern letters = decision.permits() ? GRANTED : DENIED;
    return matching(PATH, path, "a path pattern") + " " + matching(letters, permissions, "permissions of a clause that is " + decision);
  }

  private static String matching(Pattern shape, String text, String what) {
    if (!shape.matcher(text)
        .matches()) {
      throw new IllegalArgumentException("Not " + what + ": " + text);
    }
    return text;
  }

  private static String inert(String reason) {
    if (reason.indexOf('\n') >= 0 || reason.indexOf('\r') >= 0) {
      throw new SandboxRuleRejectedException("Sandbox rule reason must not contain a line break: " + reason, reason,
          SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
    if (reason.indexOf('{') >= 0 || reason.indexOf('}') >= 0) {
      throw new SandboxRuleRejectedException("Sandbox rule reason must not contain a brace: " + reason, reason,
          SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
    if (reason.contains(INCLUDE_KEYWORD)) {
      String message = "Sandbox rule reason must not contain \"" + INCLUDE_KEYWORD + "\", which AppArmor"
          + " honours inside a comment: " + reason;
      throw new SandboxRuleRejectedException(message, reason, SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
    return reason;
  }
}
