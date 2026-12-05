package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.UnknownHostException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class InJvmResolverProviderTest {

  @ParameterizedTest
  @ValueSource(strings = {"k-other.example", "allowed.example", "example.com", "github.com"})
  void answersEveryNameaTestLooksUpInsideTheTestJvm(String name) {
    assertThatThrownBy(() -> InetAddress.getAllByName(name))
        .isInstanceOf(UnknownHostException.class)
        .hasMessageContaining("a test resolves no name outside its own JVM");
  }

  @ParameterizedTest
  @ValueSource(strings = {"localhost", "127.0.0.1", "::1"})
  void stillResolvesLoopbackAndLiterals(String name) throws UnknownHostException {
    assertThat(InetAddress.getAllByName(name))
        .allMatch(InetAddress::isLoopbackAddress);
  }
}
