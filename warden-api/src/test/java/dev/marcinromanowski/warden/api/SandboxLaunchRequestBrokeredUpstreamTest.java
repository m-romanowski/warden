package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxLaunchRequestBrokeredUpstreamTest {

  private static final String CREDENTIAL = "FAKE-DECOY-NOT-REAL-credential";
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");
  private static final BrokeredRequestHandler HOLDING_A_CREDENTIAL = new BrokeredRequestHandler() {
    @Override
    public CompletableFuture<BrokeredResponse> handle(BrokeredRequest request) {
      return new CompletableFuture<>();
    }

    @Override
    public String toString() {
      return CREDENTIAL;
    }
  };

  @Test
  void requestWithoutOneCarriesNoBrokeredUpstream() {
    assertThat(builder().build()
        .brokeredUpstreams())
        .isEmpty();
  }

  @Test
  void requestCarriesEveryBrokeredUpstreamInTheOrderTheyWereAdded() {
    BrokeredUpstream first = upstream("second.broker.invalid");
    BrokeredUpstream second = upstream("first.broker.invalid");

    SandboxLaunchRequest request = builder()
        .brokeredUpstream(first)
        .brokeredUpstream(second)
        .build();

    assertThat(request.brokeredUpstreams())
        .containsExactly(first, second);
  }

  @ParameterizedTest
  @ValueSource(strings = {"model.broker.invalid", "MODEL.broker.invalid."})
  void twoUpstreamsOfOneSentinelAreRefusedAtBuildInAnySpelling(String spelling) {
    SandboxLaunchRequestBuilder builder = builder()
        .brokeredUpstream(upstream("model.broker.invalid"))
        .brokeredUpstream(upstream(spelling));

    assertThatThrownBy(builder::build)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("two brokered upstreams use sentinel model.broker.invalid");
  }

  @Test
  void canonicalConstructorRefusesTwoUpstreamsOfOneSentinelAndCopiesTheListItIsGiven() {
    List<BrokeredUpstream> given = new ArrayList<>(List.of(upstream("model.broker.invalid")));
    SandboxLaunchRequest request = fromComponents(given);
    given.add(upstream("model.broker.invalid"));

    assertThat(request.brokeredUpstreams())
        .hasSize(1);
    assertThatThrownBy(() -> fromComponents(given))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("two brokered upstreams use sentinel model.broker.invalid");
  }

  @Test
  void bindingAddsNoNetworkRuleOfItsOwn() {
    SandboxLaunchRequest request = builder()
        .denyNetwork("api.example.com", "reached through the sentinel only")
        .brokeredUpstream(upstream("model.broker.invalid"))
        .build();

    assertThat(request.networkRules())
        .containsExactly(new NetworkRule("api.example.com", Optional.empty(), Decision.DENY, "reached through the sentinel only"));
  }

  @Test
  void textOfRequestNamesTheSentinelAndItsRoutesAndNothingOfTheHook() {
    SandboxLaunchRequest request = builder()
        .brokeredUpstream(upstream("model.broker.invalid"))
        .build();

    assertThat(request.toString())
        .contains("brokeredUpstreams=[BrokeredUpstream[model.broker.invalid [POST /v1/responses]]]")
        .doesNotContain(CREDENTIAL);
  }

  private static BrokeredUpstream upstream(String sentinel) {
    return BrokeredUpstream.sentinel(sentinel, HOLDING_A_CREDENTIAL, RESPONSES);
  }

  private static SandboxLaunchRequestBuilder builder() {
    return SandboxLaunchRequest.command("agent", "run")
        .sandboxRoot(Path.of("/tmp/workspace"))
        .logFile(new File("/tmp/launch.log"));
  }

  private static SandboxLaunchRequest fromComponents(List<BrokeredUpstream> upstreams) {
    return new SandboxLaunchRequest(List.of("agent"), null, Map.of(), Set.of(), new File("/tmp/launch.log"), TerminalMode.NONE,
        false, Optional.empty(), List.of(), List.of(), Path.of("/tmp/workspace"), List.of(), Optional.empty(), Optional.empty(),
        upstreams, SandboxTimeouts.defaults(), SandboxLimits.defaults());
  }
}
