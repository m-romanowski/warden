package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class NetworkRuleResolverTest {

  private static final Pattern CODE_POINT = Pattern.compile("\\{([0-9a-f]+)}");

  @ParameterizedTest
  @ValueSource(strings = {"*.nothing.example.", "*.nothing.example", "nothing.example.", "[2001:db8::1]", "192.0.2.1"})
  void leavesTheRulesBehindRuleThatMatchesNothingInForce(String pattern) {
    List<NetworkRule> rules = List.of(
        NetworkRule.allowHost(pattern, "a pattern no request here matches"),
        NetworkRule.allowHost("allowed.example", "the one allowed host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of("allowed.example"), 443))
        .isEqualTo(Decision.ALLOW);
    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of("other.example"), 443))
        .isEqualTo(Decision.ASK);
  }

  @ParameterizedTest(name = "{1} sends {2} for {0}")
  @CsvSource({
      "ΟΔΟΣ.example, 'curl, wget, git, Node, Bun', xn--pxavbq.example",
      "ΟΔΟΣ.example, Python requests, xn--pxavbm.example",
      "ＦＡß.example, 'curl, wget, git, Node, Bun', xn--fa-hia.example",
      "FAẞ.example, 'curl, wget, git, requests, Node, Bun', xn--fa-hia.example",
      "faß.example, 'curl, wget, git, requests, Node, Bun', xn--fa-hia.example",
      "faß.example, Python urllib, fass.example",
      "bü{ad}cher.example, 'curl, wget, git, urllib, Node, Bun', xn--bcher-kva.example",
      "bücher。example, 'curl, wget, git, Node, Bun', xn--bcher-kva.example",
      "ශ්{200d}රී.example, 'curl, wget, git, requests, Node, Bun', xn--10cl1a0b660p.example",
      "क्{200c}ष.example, 'curl, wget, git, requests, Node, Bun', xn--11b2ezcs70k.example",
      "ex１２３.example, 'curl, wget, git, Node, Bun', ex123.example",
      "１９８.５１.１００.８, 'curl, wget, git, Node, Bun', 198.51.100.8",
      "İstanbul.example, 'curl, wget, git, requests, Node, Bun', xn--istanbul-o0e.example",
      "❤{fe0f}.example, 'curl, wget, git, Node, Bun', xn--qei.example",
      "a{115f}b.example, Node URL parser, ab.example",
      "a{1160}b.example, Node URL parser, ab.example",
      "a{17b4}b.example, Node URL parser, ab.example",
      "a{17b5}b.example, Node URL parser, ab.example",
      "a{3164}b.example, Node URL parser, ab.example",
      "a{ffa0}b.example, Node URL parser, ab.example",
      "a{1806}b.example, Python urllib over https, ab.example",
      "a{2f868}b.example, Python urllib over https, xn--ab-2364a.example",
      "{2f868}.example, Python urllib over https, xn--j74i.example",
      "a{2f874}b.example, Python urllib over https, xn--ab-9m3d.example",
      "{2f874}.example, Python urllib over https, xn--x1t.example",
      "a{2f91f}b.example, Python urllib over https, xn--ab-5d6b.example",
      "{2f91f}.example, Python urllib over https, xn--kbo.example",
      "a{2f95f}b.example, Python urllib over https, xn--ab-9u0f.example",
      "{2f95f}.example, Python urllib over https, xn--xsz.example",
      "a{2f9bf}b.example, Python urllib over https, xn--ab-eg2c.example",
      "{2f9bf}.example, Python urllib over https, xn--bcq.example"
  })
  void denyRefusesTheSpellingEachMeasuredClientSendsForItsName(String denied, String clients, String sent) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(spelled(denied), Optional.empty(), Decision.DENY, "the denied name"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(sent), 443))
        .isEqualTo(Decision.DENY);
  }

  @ParameterizedTest
  @CsvSource({
      "{5f53}{5f53}.example, xn--x1tsc.example",
      "{5f53}{5f53}.example, xn--x1trc.example",
      "{5f53}{5f53}.example, xn--x1ta.example",
      "{5f53}{5f53}.example, xn--u2ta.example",
      "{36fc}{36fc}.example, xn--snl5466k.example",
      "a{1806}{5f53}b.example, xn--ab-0p3d.example",
      "a{1806}{36fc}b.example, xn--ab-uf8a.example"
  })
  void denyRefusesTheIdna2003SpellingOfEveryWayItsNameIsTyped(String denied, String sent) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(spelled(denied), Optional.empty(), Decision.DENY, "the denied name"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(sent), 443))
        .isEqualTo(Decision.DENY);
  }

  @Test
  void denyRefusesTheIdna2003SpellingOfEveryMixedNameaSweepOfPythonsCodecProduced() throws IOException {
    List<String> missed = new ArrayList<>();
    InputStream resource = Preconditions.nonNull(NetworkRuleResolverTest.class.getResourceAsStream("idna2003-mixed-names.tsv"), "names");
    try (BufferedReader names = new BufferedReader(new InputStreamReader(resource, StandardCharsets.UTF_8))) {
      for (String line = names.readLine(); line != null; line = names.readLine()) {
        String[] fields = line.split("\t");
        List<NetworkRule> rules = List.of(
            new NetworkRule(fields[0], Optional.empty(), Decision.DENY, "the denied name"),
            NetworkRule.allowHost("*", "every other host")
        );
        if (NetworkRuleResolver.resolve(rules, CanonicalHost.of(fields[1]), 443) != Decision.DENY) {
          missed.add(line);
        }
      }
    }

    assertThat(missed)
        .isEmpty();
  }

  @ParameterizedTest
  @CsvSource({
      "faß.example, fass.example",
      "ශ්{200d}රී.example, xn--10cl1a0b.example",
      "क्{200c}ष.example, xn--11b2ezc.example",
      "οδος.example, xn--pxavbq.example",
      "οδοσ.example, xn--pxavbm.example",
      "*.faß.example, a.fass.example",
      "*.ΟΔΟΣ.example, a.xn--pxavbm.example",
      "*.ශ්{200d}රී.example, a.b.xn--10cl1a0b.example",
      "ασ{301}.example, xn--lsa56aub.example",
      "α{308}σ.example, xn--ssa15avb.example",
      "ασ1.example, xn--1-ylb5c.example"
  })
  void denyOnaNameWithaDeviationCharacterRefusesItsTransitionalAndFinalSigmaSpellings(String denied, String spelling) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(spelled(denied), Optional.empty(), Decision.DENY, "the denied name"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(spelling), 443))
        .isEqualTo(Decision.DENY);
  }

  @ParameterizedTest
  @CsvSource({
      "istanbul.example, xn--istanbul-o0e.example",
      "bucher.example, xn--bcher-kva.example",
      "xn--fa-hia.example, fa.example",
      "*.faß.example, fass.example",
      "*.1.2, foo.1.0.0.2",
      "*.1.2, 1.0.0.2",
      "faß.example, a.fass.example"
  })
  void denyRefusesNoSpellingOfAnotherName(String denied, String other) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(spelled(denied), Optional.empty(), Decision.DENY, "the denied name"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(other), 443))
        .isEqualTo(Decision.ALLOW);
  }

  @ParameterizedTest
  @CsvSource({"*.2, 93.184.215.2", "*.0.2, 1.0.0.2", "*.0.0.2, 1.0.0.2", "*.2, 1.0.0.2"})
  void suffixDenyLeavesEveryAddressLiteralToTheOtherRules(String deniedSuffix, String address) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(deniedSuffix, Optional.empty(), Decision.DENY, "every name below the suffix"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(address), 443))
        .isEqualTo(Decision.ALLOW);
    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of("foo" + deniedSuffix.substring(1)), 443))
        .isEqualTo(Decision.DENY);
  }

  @ParameterizedTest(name = "a deny on {0} also refuses {1}, {2}")
  @CsvSource({
      "fass.example, xn--fa-hia.example, ß and ss",
      "xn--10cl1a0b.example, xn--10cl1a0b660p.example, a joiner",
      "σα.example, xn--mxa7a.example, ς and σ anywhere in a label",
      "ασα.example, xn--mxaa4c.example, ς and σ anywhere in a label",
      "ασ{301}α.example, xn--lsa56ab0e.example, ς and σ anywhere in a label",
      "1σ.example, xn--1-ymb.example, ς and σ anywhere in a label",
      "a{1806}b.example, ab.example, U+1806",
      "ab.example, xn--ab-h0o.example, U+1806",
      "{2136a}.example, xn--snl.example, a remapped compatibility ideograph's current and Unicode 3.2 forms",
      "{36fc}.example, xn--j74i.example, a remapped compatibility ideograph's current and Unicode 3.2 forms"
  })
  void denyAlsoRefusesTheNamesItsFoldedKeyJoins(String denied, String other, String widening) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(spelled(denied), Optional.empty(), Decision.DENY, "the denied name"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(other), 443))
        .isEqualTo(Decision.DENY);
  }

  @ParameterizedTest(name = "a deny on {0} leaves {1}")
  @CsvSource({
      "faß.example, faß.other",
      "fass.example, fass.other",
      "a.b.example, a.c.example",
      "*.faß.example, x.faß.other"
  })
  void denyComparesEveryLabelOfTheName(String denied, String other) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(denied, Optional.empty(), Decision.DENY, "the denied name"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(other), 443))
        .isEqualTo(Decision.ALLOW);
  }

  @Test
  void theFoldedKeyJoinsOnlyTheNamedClassesOverEveryNameOneCodePointMakes() {
    Map<String, Set<String>> joinedByKey = new HashMap<>();
    int names = 0;
    for (int codePoint = 0; codePoint <= Character.MAX_CODE_POINT; codePoint++) {
      if (Character.getType(codePoint) == Character.SURROGATE) {
        continue;
      }
      String typed = Character.toString(codePoint);
      for (String name : List.of("a" + typed + "b.example", typed + ".example")) {
        Optional<String> pattern = rulePattern(name);
        if (pattern.isEmpty()) {
          continue;
        }
        names++;
        joinedByKey.computeIfAbsent(foldedKey(pattern.get()), key -> new TreeSet<>())
            .add(pattern.get());
      }
    }

    assertThat(names)
        .isEqualTo(338_765);
    assertThat(joinedByKey.values()
        .stream()
        .filter(joined -> joined.size() > 1)
        .map(joined -> String.join(" ", joined))
        .sorted()
        .toList())
        .containsExactly(
            "ab.example xn--ab-h0o.example", "assb.example xn--ab-gia.example", "ss.example xn--zca.example",
            "xn--3xa.example xn--4xa.example", "xn--ab-0p3d.example xn--ab-9m3d.example", "xn--ab-2364a.example xn--ab-uf8a.example",
            "xn--ab-5d6b.example xn--ab-wd77a.example", "xn--ab-9u0f.example xn--ab-r00f.example",
            "xn--ab-eg2c.example xn--ab-tq7b.example", "xn--ab-sbc.example xn--ab-vbc.example", "xn--bcq.example xn--gro.example",
            "xn--hb5j.example xn--kbo.example", "xn--j74i.example xn--snl.example", "xn--ruz.example xn--xsz.example",
            "xn--u2t.example xn--x1t.example"
        );
  }

  private static Optional<String> rulePattern(String name) {
    try {
      return Optional.of(new NetworkRule(name, Optional.empty(), Decision.DENY, "a one code point name")
          .hostPattern());
    } catch (RuntimeException refused) {
      return Optional.empty();
    }
  }

  private static String foldedKey(String pattern) {
    StringBuilder key = new StringBuilder();
    for (String label : pattern.split("\\.")) {
      key.append(NetworkDenySpellings.key(label))
          .append('.');
    }
    return key.toString();
  }

  @ParameterizedTest
  @CsvSource({
      "faß.example, xn--fa-hia.example, fass.example",
      "ශ්{200d}රී.example, xn--10cl1a0b660p.example, xn--10cl1a0b.example",
      "क्{200c}ष.example, xn--11b2ezcs70k.example, xn--11b2ezc.example",
      "οδος.example, xn--pxavbm.example, xn--pxavbq.example",
      "ΟΔΟΣ.example, xn--pxavbq.example, xn--pxavbm.example",
      "İstanbul.example, xn--istanbul-o0e.example, istanbul.example",
      "*.faß.example, a.xn--fa-hia.example, a.fass.example",
      "*.ΟΔΟΣ.example, a.xn--pxavbq.example, a.xn--pxavbm.example"
  })
  void allowGrantsOnlyTheNameItSpells(String allowed, String itsSpelling, String other) {
    List<NetworkRule> rules = List.of(
        NetworkRule.allowHost(spelled(allowed), "the allowed name"),
        NetworkRule.denyAll("every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(itsSpelling), 443))
        .isEqualTo(Decision.ALLOW);
    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(other), 443))
        .isEqualTo(Decision.DENY);
  }

  @ParameterizedTest
  @CsvSource({"*.1.2, foo.1.2", "*.1.2, a.b.1.2", "*.127.1, foo.127.1"})
  void suffixRuleCoversTheNamesBelowItsLabels(String denied, String below) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(spelled(denied), Optional.empty(), Decision.DENY, "the denied suffix"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(below), 443))
        .isEqualTo(Decision.DENY);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "xn--fa-hia.example", "*.xn--pxavbm.example", "xn--10cl1a0b660p.example", "*.1.2", "192.0.2.1", "[2001:db8::1]",
      "*.İstanbul.example", "xn--qei.example", "*.xn--11b2ezcs70k.example", "under_score.example"
  })
  void decidesEveryRequestBehindaDenyTheGrammarAccepts(String denied) {
    List<NetworkRule> rules = List.of(
        new NetworkRule(spelled(denied), Optional.empty(), Decision.DENY, "a pattern the grammar accepts"),
        NetworkRule.allowHost("*", "every other host")
    );

    assertThat(List.of("other.example", "a.xn--mnchen-3ya.de", "xn--bcher-kva.example", "192.0.2.2", "2001:db8::2"))
        .allSatisfy(host -> assertThat(NetworkRuleResolver.resolve(rules, CanonicalHost.of(host), 443))
            .isEqualTo(Decision.ALLOW));
  }

  private static String spelled(String spelling) {
    return CODE_POINT.matcher(spelling)
        .replaceAll(codePoint -> Character.toString(Integer.parseInt(codePoint.group(1), 16)));
  }
}
