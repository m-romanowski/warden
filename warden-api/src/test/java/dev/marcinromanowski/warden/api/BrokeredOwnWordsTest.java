package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class BrokeredOwnWordsTest {

  private static final HttpHeaders NO_FIELDS = HttpHeaders.of(Map.of(), (name, value) -> true);

  @Test
  void ownWordsGoOutAsTheyWereGivenToEverySubscriber() {
    byte[] given = bytes("as given");
    BrokeredResponse answer = BrokeredResponse.of(403, NO_FIELDS, given);
    given[0] = 'X';

    assertThat(List.of(read(answer, 1), read(answer, 5)))
        .containsOnly("as given|complete");
  }

  @ParameterizedTest
  @CsvSource({"'', 1, |complete", "words, 0, |failed", "words, -1, |failed"})
  void anEmptyBodyEndsAtOnceAndDemandThatIsNotPositiveFails(String words, long demand, String seen) {
    assertThat(read(BrokeredResponse.of(200, NO_FIELDS, bytes(words)), demand))
        .isEqualTo(seen);
  }

  @Test
  void cancelledOwnWordsGiveNothingMore() {
    BodyReader reader = new BodyReader();
    BrokeredResponse answer = BrokeredResponse.of(200, NO_FIELDS, bytes("words"));
    answer.body()
        .subscribe(reader);
    reader.cancel();
    reader.request(1);

    assertThat(reader.seen())
        .isEqualTo("|open");
  }

  private static String read(BrokeredResponse answer, long demand) {
    BodyReader reader = new BodyReader();
    answer.body()
        .subscribe(reader);
    reader.request(demand);
    reader.request(1);
    return reader.seen();
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.UTF_8);
  }
}
