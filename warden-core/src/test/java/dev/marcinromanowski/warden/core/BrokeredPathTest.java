package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.util.List;
import java.util.Optional;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class BrokeredPathTest {

  private static final String SENTINEL = "s.broker.invalid";
  private static final String EXACT_SENTINEL = "e.broker.invalid";
  private static final String GRAMMAR = "refused=403 the path is outside the brokered path grammar";
  private static final String NO_ROUTE = "refused=403 no brokered route matches";

  private final ScriptedHook hook = ScriptedHook.answering(200, "brokered");
  private BrokeredChain chain;

  @AfterEach
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void stop() throws Exception {
    if (chain != null) {
      chain.close();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/v1/messages/../x", "/v1/messages/./x", "/v1/messages/..", "/v1/messages;a=b", "/v1//messages", "/v1/messages#x",
      "/v1/%2e%2e/x", "/v1/%2E%2E/x", "/v1/%2e/x", "/v1/%2E/x", "/v1/a%2fb", "/v1/a%2Fb", "/v1/a%5cb", "/v1/a%5Cb", "/v1/a%3bb",
      "/v1/a%3Bb", "/v1/a%3fb", "/v1/a%3Fb", "/v1/a%23b", "/v1/a%25b", "/v1/a%00b", "/v1/a%7Fb", "/v1/a%20b", "/v1/a%2", "/v1/a%G1",
      "/v1/a b", "/v1/a\tb", "/v1/aéb", "/v1/%C0%AE", "/v1/%E0%80%AE", "/v1/%ED%A0%80", "/v1/%C3", "/v1/%C3x", "/v1/.../x",
      "/v1/..%20/x", "/v1/x/...", "v1/x", "", "/v1/%EF%BC%8E%EF%BC%8E%EF%BC%8F", "/v1/%E2%80%A5", "/v1/%E2%84%80", "/v1/%EF%B9%A8",
      "/v1/%EF%BC%BC", "/v1/%C2%85", "/v1/%E3%80%80%2e", "/v1/..%C2%A0/x", "/v1/..%E3%80%80/x", "/v1/.%C2%AD./x", "/v1/a%E2%80%8Bb",
      "/v1/a%EF%BB%BFb", "/v1/a%F3%A0%80%81b", "/v1/.%CD%8F./x", "/v1/.%EF%B8%8F./x", "/v1/..%E1%9A%80/x", "/v1/..%E2%80%A8/x",
      "/v1/a%E2%80%8Db", "/v1/a%E2%80%8Cb"
  })
  void refusesEverySpellingOutsideTheGrammar(String path) {
    assertThat(BrokeredPath.inGrammar(path))
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/v1/messages", "/v1/messages/", "/", "/v1/%6dessages", "/v1/%C3%A9", "/v1/a-b.c_d~e!$&'()*+,=:@x",
      "/v1/%41%7e", "/v1/x.y", "/v1/.x", "/v1/x.", "/v1/%F0%9F%98%80", "/v1/a+b", "/v1/..+"})
  void admitsEveryPathOfTheGrammar(String path) {
    assertThat(BrokeredPath.inGrammar(path))
        .isTrue();
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
          "http://s.broker.invalid/v1/x?a=b | /v1/x | a=b",
          "http://s.broker.invalid/v1/x? | /v1/x | ''",
          "http://s.broker.invalid:80/v1/x | /v1/x | ",
          "/v1/x?a=b?c | /v1/x | a=b?c",
          "/v1/x | /v1/x | "
      }
  )
  void takesThePathAfterTheAuthorityUpToTheFirstQuestionMark(String target, String path, String query) {
    Optional<BrokeredPath> read = BrokeredPath.of(new SentTarget("POST", target));

    assertThat(read)
        .contains(new BrokeredPath(path, Optional.ofNullable(query)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"http://s.broker.invalid/v1/x#y", "/v1/x?a#b", "http:/v1/x", "http://s.broker.invalid", "*"})
  void readsNoBrokeredPathFromaTargetOutsideTheGrammar(String target) {
    assertThat(BrokeredPath.of(new SentTarget("POST", target)))
        .isEmpty();
  }

  @Test
  void matchesaPrefixOnlyWithItsTrailingSlash() {
    BrokeredPath beta = new BrokeredPath("/v1beta/x", Optional.empty());
    BrokeredPath under = new BrokeredPath("/v1/x", Optional.empty());

    assertThat(beta.matchedBy(List.of(BrokeredRoute.prefix("POST", "/v1/")), "POST"))
        .isFalse();
    assertThat(under.matchedBy(List.of(BrokeredRoute.prefix("POST", "/v1/")), "POST"))
        .isTrue();
  }

  @Test
  void matchesTheMethodExactlyAndaQueryOnlyOnaRouteThatAdmitsOne() {
    BrokeredPath bare = new BrokeredPath("/v1/x", Optional.empty());
    BrokeredPath empty = new BrokeredPath("/v1/x", Optional.of(""));

    assertThat(bare.matchedBy(List.of(BrokeredRoute.exact("POST", "/v1/x")), "post"))
        .isFalse();
    assertThat(empty.matchedBy(List.of(BrokeredRoute.exact("POST", "/v1/x")), "POST"))
        .isFalse();
    assertThat(empty.matchedBy(List.of(BrokeredRoute.exact("POST", "/v1/x")
        .withQuery()), "POST"))
        .isTrue();
    assertThat(bare.matchedBy(List.of(BrokeredRoute.exact("POST", "/v1/x")
        .withQuery()), "POST"))
        .isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "/v1/messages/../x", "/v1/messages/./x", "/v1/messages;a=b", "/v1//messages", "/v1/messages#x", "/v1/%2e%2e/x", "/v1/%2E%2E/x",
      "/v1/%2e/x", "/v1/%2E/x", "/v1/a%2fb", "/v1/a%2Fb", "/v1/a%5cb", "/v1/a%5Cb", "/v1/a%3bb", "/v1/a%3Bb", "/v1/a%3fb",
      "/v1/a%3Fb", "/v1/a%23b", "/v1/a%25b", "/v1/a%00b", "/v1/a%7Fb", "/v1/a%20b", "/v1/a%2", "/v1/a%G1", "/v1/a b", "/v1/aéb",
      "/v1/%C0%AE", "/v1/%E0%80%AE", "/v1/%ED%A0%80", "/v1/%C3", "/v1/.../x", "/v1/..%20/x"
  })
  void refusesEverySpellingThroughTheProxyInBothForms(String path) throws Exception {
    chain = BrokeredChain.local(List.of(prefixUpstream()));

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + path));
    HttpTester.Response origin = chain.send(post(path));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .allMatch(status -> status == HttpStatus.FORBIDDEN_403 || status == HttpStatus.BAD_REQUEST_400);
    assertThat(hook.calls())
        .isZero();
  }

  @Test
  void admitsAnEscapedLetterUnderaPrefixAndRefusesItOnTheExactRouteItSpellsInBothForms() throws Exception {
    BrokeredUpstream exact = BrokeredUpstream.sentinel(EXACT_SENTINEL, hook, BrokeredRoute.exact("POST", "/v1/messages"));
    chain = BrokeredChain.local(List.of(prefixUpstream(), exact));

    HttpTester.Response underPrefix = chain.send(post("http://" + SENTINEL + "/v1/%6dessages"));
    HttpTester.Response underPrefixOrigin = chain.send(post("/v1/%6dessages"));
    HttpTester.Response onExact = chain.send(postTo(EXACT_SENTINEL, "http://" + EXACT_SENTINEL + "/v1/%6dessages"));
    HttpTester.Response onExactOrigin = chain.send(postTo(EXACT_SENTINEL, "/v1/%6dessages"));

    assertThat(List.of(underPrefix.getStatus(), underPrefixOrigin.getStatus()))
        .containsOnly(HttpStatus.OK_200);
    assertThat(List.of(onExact.getStatus(), onExactOrigin.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(hook.requests())
        .extracting(request -> request.path())
        .containsExactly("/v1/%6dessages", "/v1/%6dessages");
    assertThat(chain.awaitExchangeLines(4))
        .filteredOn(line -> line.contains(EXACT_SENTINEL))
        .allMatch(line -> line.endsWith(NO_ROUTE));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/v1/%2e%2e/x", "/v1/x%2F..%2Fy", "/v1//x", "/v1/x#/../y"})
  void refusesWithItsOwnLineWhatJettyAdmitsUnderUnsafeCompliance(String path) throws Exception {
    chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(prefixUpstream()))
        .withUnsafeUris());

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + path));
    HttpTester.Response origin = chain.send(post(path));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(chain.awaitExchangeLines(2))
        .hasSize(2)
        .allMatch(line -> line.endsWith(GRAMMAR));
    assertThat(hook.calls())
        .isZero();
  }

  @Test
  void refusesUserinfoWithItsOwnLineUnderUnsafeCompliance() throws Exception {
    chain = BrokeredChain.start(BrokeredChainSettings.of(List.of(prefixUpstream()))
        .withUnsafeUris());

    HttpTester.Response response = chain.send(post("http://u:p@" + SENTINEL + "/v1/x"));

    assertThat(response.getStatus())
        .isIn(HttpStatus.BAD_REQUEST_400, HttpStatus.FORBIDDEN_403);
    assertThat(chain.awaitExchangeLines(1))
        .singleElement()
        .satisfies(line -> assertThat(line)
            .containsAnyOf("refused=400 the request line and its parsed target disagree", GRAMMAR));
    assertThat(hook.calls())
        .isZero();
  }

  @Test
  void refusesaDotSegmentJettyPassesOnRawUnderDefaultCompliance() throws Exception {
    BrokeredUpstream messages = BrokeredUpstream.sentinel(SENTINEL, hook, BrokeredRoute.prefix("POST", "/v1/messages/"));
    chain = BrokeredChain.local(List.of(messages));

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + "/v1/messages/../x"));
    HttpTester.Response origin = chain.send(post("/v1/messages/../x"));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(chain.awaitExchangeLines(2))
        .hasSize(2)
        .allMatch(line -> line.endsWith(GRAMMAR));
    assertThat(hook.calls())
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/v1/%EF%BC%8E%EF%BC%8E%EF%BC%8F", "/v1/%E2%80%A5", "/v1/%E2%84%80", "/v1/%EF%B9%A8", "/v1/%EF%BC%BC"})
  void refusesEveryEscapeWhoseNfkcFormHoldsaSeparatorOrDotsInBothForms(String path) throws Exception {
    chain = BrokeredChain.local(List.of(prefixUpstream()));

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + path));
    HttpTester.Response origin = chain.send(post(path));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(hook.calls())
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/v1/..%C2%A0/x", "/v1/..%E3%80%80/x", "/v1/..%E1%9A%80/x", "/v1/..%E2%80%A8/x"})
  void refusesaSegmentOfDotsAndUnicodeWhiteSpaceInBothForms(String path) throws Exception {
    chain = BrokeredChain.local(List.of(prefixUpstream()));

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + path));
    HttpTester.Response origin = chain.send(post(path));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(chain.awaitExchangeLines(2))
        .hasSize(2)
        .allMatch(line -> line.endsWith(GRAMMAR));
    assertThat(hook.calls())
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(strings = {"/v1/.%C2%AD./x", "/v1/a%E2%80%8Bb", "/v1/a%EF%BB%BFb", "/v1/.%CD%8F./x", "/v1/.%EF%B8%8F./x"})
  void refusesaSegmentHoldingaDefaultIgnorableCodePointInBothForms(String path) throws Exception {
    chain = BrokeredChain.local(List.of(prefixUpstream()));

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + path));
    HttpTester.Response origin = chain.send(post(path));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(chain.awaitExchangeLines(2))
        .hasSize(2)
        .allMatch(line -> line.endsWith(GRAMMAR));
    assertThat(hook.calls())
        .isZero();
  }

  @Test
  void admitsaLatinLetterEscapeUnderaPrefixInBothForms() throws Exception {
    chain = BrokeredChain.local(List.of(prefixUpstream()));

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + "/v1/%C3%A9"));
    HttpTester.Response origin = chain.send(post("/v1/%C3%A9"));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .containsOnly(HttpStatus.OK_200);
    assertThat(hook.requests())
        .extracting(request -> request.path())
        .containsExactly("/v1/%C3%A9", "/v1/%C3%A9");
  }

  @Test
  void refusesaSchemeWithoutAuthorityAndaLowerCaseMethodWithoutCallingTheHook() throws Exception {
    chain = BrokeredChain.local(List.of(prefixUpstream()));

    HttpTester.Response schemeOnly = chain.send(post("http:/v1/x"));
    HttpTester.Response lowerCaseAbsolute = chain.send("post http://" + SENTINEL + "/v1/x HTTP/1.1\r\nHost: " + SENTINEL
        + "\r\nContent-Length: 0\r\n\r\n");
    HttpTester.Response lowerCaseOrigin = chain.send("post /v1/x HTTP/1.1\r\nHost: " + SENTINEL + "\r\nContent-Length: 0\r\n\r\n");

    assertThat(List.of(schemeOnly.getStatus(), lowerCaseAbsolute.getStatus(), lowerCaseOrigin.getStatus()))
        .allMatch(status -> status == HttpStatus.FORBIDDEN_403 || status == HttpStatus.BAD_REQUEST_400);
    assertThat(chain.awaitExchangeLines(3))
        .filteredOn(line -> line.startsWith("HTTP post"))
        .hasSize(2)
        .allMatch(line -> line.endsWith(NO_ROUTE));
    assertThat(hook.calls())
        .isZero();
  }

  @Test
  void brokersAnHttp10AbsoluteRequestWithoutHostUnderTheSameRule() throws Exception {
    chain = BrokeredChain.local(List.of(prefixUpstream()));

    HttpTester.Response admitted = chain.send("POST http://" + SENTINEL + "/v1/x HTTP/1.0\r\nContent-Length: 0\r\n\r\n");
    HttpTester.Response refused = chain.send("POST http://" + SENTINEL + "/v1/../x HTTP/1.0\r\nContent-Length: 0\r\n\r\n");

    assertThat(admitted.getStatus())
        .isEqualTo(HttpStatus.OK_200);
    assertThat(refused.getStatus())
        .isEqualTo(HttpStatus.FORBIDDEN_403);
    assertThat(hook.calls())
        .isOne();
  }

  @Test
  void refusesAnEmptyQueryOnaRouteWithoutQueryInBothForms() throws Exception {
    BrokeredUpstream exact = BrokeredUpstream.sentinel(SENTINEL, hook, BrokeredRoute.exact("POST", "/v1/x"));
    chain = BrokeredChain.local(List.of(exact));

    HttpTester.Response absolute = chain.send(post("http://" + SENTINEL + "/v1/x?"));
    HttpTester.Response origin = chain.send(post("/v1/x?"));

    assertThat(List.of(absolute.getStatus(), origin.getStatus()))
        .containsOnly(HttpStatus.FORBIDDEN_403);
    assertThat(chain.awaitExchangeLines(2))
        .hasSize(2)
        .allMatch(line -> line.endsWith(NO_ROUTE));
    assertThat(hook.calls())
        .isZero();
  }

  private BrokeredUpstream prefixUpstream() {
    return BrokeredUpstream.sentinel(SENTINEL, hook, BrokeredRoute.prefix("POST", "/v1/"));
  }

  private static String post(String target) {
    return postTo(SENTINEL, target);
  }

  private static String postTo(String host, String target) {
    return "POST " + target + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 0\r\n\r\n";
  }
}
