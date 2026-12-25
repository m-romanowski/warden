package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class BrokeredRouteTest {

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
          "TRACE | route method TRACE echoes the request",
          "TRACK | route method TRACK echoes the request",
          "trace | route method trace echoes the request",
          "CONNECT | route method CONNECT opens a tunnel",
          "'PO ST' | route method PO ST is not a token",
          "'GET/' | route method GET/ is not a token",
          "'' | route method  is not a token"
      }
  )
  void refusesaMethodThatIsNoTokenEchoesTheRequestOrOpensaTunnel(String method, String message) {
    assertThatThrownBy(() -> BrokeredRoute.exact(method, "/v1/responses"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(message);
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
          "v1 | route path v1 does not start with /",
          "'' | route path  does not start with /",
          "/v1//x | route path /v1//x holds an empty segment",
          "/v1/./x | route path /v1/./x holds a dot segment",
          "/v1/../x | route path /v1/../x holds a dot segment",
          "/v1/.. | route path /v1/.. holds a dot segment",
          "/v1/.../x | route path /v1/.../x holds a dot segment",
          "/v1/%6d | route path /v1/%6d holds %, outside the plain path grammar",
          "/v1;a | route path /v1;a holds ;, outside the plain path grammar",
          "/v1?x | route path /v1?x holds ?, outside the plain path grammar",
          "/v1#x | route path /v1#x holds #, outside the plain path grammar",
          "/v1 x | route path /v1 x holds U+0020, outside the plain path grammar",
          "/v1é | route path /v1é holds U+00E9, outside the plain path grammar"
      }
  )
  void refusesaPathOutsideThePlainGrammar(String path, String message) {
    assertThatThrownBy(() -> BrokeredRoute.exact("POST", path))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(message);
  }

  @Test
  void refusesaPathHoldingaBackslash() {
    assertThatThrownBy(() -> BrokeredRoute.exact("POST", "/v1\\x"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("route path /v1\\x holds \\, outside the plain path grammar");
  }

  @Test
  void refusesaPathHoldingaControlCharacter() {
    assertThatThrownBy(() -> BrokeredRoute.exact("POST", "/v1\tx"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("route path /v1\tx holds U+0009, outside the plain path grammar");
  }

  @Test
  void refusesaPrefixThatDoesNotEndInaSlash() {
    assertThatThrownBy(() -> BrokeredRoute.prefix("GET", "/v1"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("route prefix /v1 does not end in /, so it would also match /v1beta");
  }

  @Test
  void buildsaRouteInThePlainGrammar() {
    BrokeredRoute route = BrokeredRoute.exact("POST", "/v1/responses");

    assertThat(route.method())
        .isEqualTo("POST");
    assertThat(route.path())
        .isEqualTo("/v1/responses");
    assertThat(route.isPrefix())
        .isFalse();
    assertThat(route.admitsQuery())
        .isFalse();
    assertThat(BrokeredRoute.exact("GET", "/v1/a-b.c_d~e!$&'()*+,=:@/x"))
        .hasToString("GET /v1/a-b.c_d~e!$&'()*+,=:@/x");
  }

  @Test
  void isEqualByValueAndPrintsItsShape() {
    assertThat(BrokeredRoute.exact("POST", "/v1/responses"))
        .isEqualTo(BrokeredRoute.exact("POST", "/v1/responses"))
        .hasSameHashCodeAs(BrokeredRoute.exact("POST", "/v1/responses"))
        .isNotEqualTo(BrokeredRoute.exact("post", "/v1/responses"))
        .isNotEqualTo(BrokeredRoute.exact("POST", "/v1/responses")
            .withQuery())
        .hasToString("POST /v1/responses");
    assertThat(BrokeredRoute.prefix("GET", "/v1/models/"))
        .isNotEqualTo(BrokeredRoute.exact("GET", "/v1/models/"))
        .hasToString("GET /v1/models/*");
    assertThat(BrokeredRoute.prefix("GET", "/v1/models/")
        .withQuery())
        .hasToString("GET /v1/models/*?*")
        .extracting(BrokeredRoute::admitsQuery)
        .isEqualTo(true);
  }
}
