package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ScriptedDescriptors.ipv4;
import static dev.marcinromanowski.warden.core.ScriptedDescriptors.listener;
import static dev.marcinromanowski.warden.core.ScriptedDescriptors.mapped;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.net.InetAddress;
import org.junit.jupiter.api.Test;

class ListenerDiscoveryTest {

  private static final InetAddress PRIMARY = InetAddress.ofLiteral("127.0.0.1");
  private static final InetAddress OTHER = InetAddress.ofLiteral("127.0.0.2");
  private static final int PORT = 47_001;
  private static final long PID = 4242;
  private static final SocketAnswer LISTENER = SocketAnswer.of(listener(ListenerDiscovery.IPV4_FLAG, ipv4(PRIMARY), PORT, 0xabc));

  @Test
  void copiesTheOneListenerAtThePrimaryAddressAndPortAfterCheckingTheCopyIsThatSocket() throws IOException {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(5, SocketAnswer.of(listener(ListenerDiscovery.IPV4_FLAG, ipv4(OTHER), PORT, 0x111)))
        .socket(6, LISTENER)
        .copyAnswers(100, LISTENER);

    HeldDescriptor copy = ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT);

    assertThat(copy.descriptor())
        .isEqualTo(100);
    assertThat(calls.calls)
        .containsExactly("list 0", "list 34", "socket 5", "socket 6", "dup 6", "fstat 100", "socket 100");
    copy.close();
  }

  @Test
  void listenerOnAnIpv6SocketAtTheMappedFormOfThePrimaryMatches() throws IOException {
    SocketAnswer mappedListener = SocketAnswer.of(listener(ListenerDiscovery.IPV6_FLAG, mapped(PRIMARY), PORT, 0xabc));
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(6, mappedListener)
        .copyAnswers(100, mappedListener);

    HeldDescriptor copy = ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT);

    assertThat(copy.descriptor())
        .isEqualTo(100);
    copy.close();
  }

  @Test
  void listingThatFillsItsBufferIsRetriedWithaBufferTwiceAsLarge() throws IOException {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(6, LISTENER)
        .copyAnswers(100, LISTENER);
    calls.listingsFull.push(1);
    calls.listingsFull.push(1);

    ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT)
        .close();

    assertThat(calls.calls)
        .startsWith("list 0", "list 33", "list 66", "list 132", "socket 6");
  }

  @Test
  void descriptorClosedBetweenTheListingAndItsReadIsSkipped() throws IOException {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(5, SocketAnswer.failed(ListenerDiscovery.EBADF))
        .socket(6, LISTENER)
        .copyAnswers(100, LISTENER);

    ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT)
        .close();

    assertThat(calls.calls)
        .contains("socket 5", "dup 6");
  }

  @Test
  void descriptorReusedForaFileBetweenTheListingAndItsReadIsSkipped() throws IOException {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(5, SocketAnswer.failed(102))
        .socket(6, LISTENER)
        .copyAnswers(100, LISTENER);
    calls.fileTypes = descriptor -> descriptor == 5 ? 0100000 : ListenerDiscovery.SOCKET_FILE;

    ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT)
        .close();

    assertThat(calls.calls)
        .containsSubsequence("socket 5", "fstat 5", "socket 6", "dup 6");
  }

  @Test
  void descriptorStillaSocketWhoseReadFailsRefuses() {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(5, SocketAnswer.failed(13))
        .socket(6, LISTENER);

    assertThatThrownBy(() -> ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("The proxy cannot keep a copy of its listener at 127.0.0.1:47001, because reading descriptor 5 failed with"
            + " errno 13");
  }

  @Test
  void twoListenersAtThePrimaryAddressRefuse() {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(5, LISTENER)
        .socket(6, LISTENER);

    assertThatThrownBy(() -> ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageEndingWith("because it found 2 listeners there, not one");
  }

  @Test
  void copyNamingAnotherSocketIsClosedAndTheDiscoveryRunsOnceMore() throws IOException {
    SocketAnswer elsewhere = SocketAnswer.of(listener(ListenerDiscovery.IPV4_FLAG, ipv4(PRIMARY), PORT, 0xdef));
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(6, LISTENER)
        .copyAnswers(100, elsewhere)
        .copyAnswers(101, LISTENER);

    HeldDescriptor copy = ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT);

    assertThat(copy.descriptor())
        .isEqualTo(101);
    assertThat(calls.calls)
        .containsSubsequence("dup 6", "socket 100", "close 100", "list 0", "dup 6", "socket 101");
    copy.close();
  }

  @Test
  void copyNamingAnotherSocketOnBothRunsRefusesAndClosesBothCopies() {
    SocketAnswer elsewhere = SocketAnswer.of(listener(ListenerDiscovery.IPV4_FLAG, ipv4(PRIMARY), PORT, 0xdef));
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(6, LISTENER)
        .copyAnswers(100, elsewhere)
        .copyAnswers(101, elsewhere);

    assertThatThrownBy(() -> ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageEndingWith("because the copy of its listener named another socket on 2 runs");
    assertThat(calls.calls)
        .contains("close 100", "close 101");
  }

  @Test
  void copyThatIsNoSocketIsKeptOpenAndTheLaunchRefused() {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(6, LISTENER);
    calls.fileTypes = descriptor -> 0100000;
    int parkedBefore = ListenerDiscovery.parked();

    assertThatThrownBy(() -> ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageEndingWith("because its copy is descriptor 100, which is no socket, and warden keeps it open for as long as this"
            + " loader lives");
    assertThat(calls.calls)
        .doesNotContain("close 100");
    assertThat(ListenerDiscovery.parked())
        .isEqualTo(parkedBefore + 1);
  }

  @Test
  void descriptorThatIsNoSocketIsNeverRead() throws IOException {
    ScriptedDescriptors calls = new ScriptedDescriptors()
        .socket(6, LISTENER)
        .copyAnswers(100, LISTENER);
    calls.listed.add(new ListedDescriptor(7, 1));

    ListenerDiscovery.copyOf(calls, PID, PRIMARY, PORT)
        .close();

    assertThat(calls.calls)
        .doesNotContain("socket 7");
  }

  @Test
  void heldDescriptorClosesOnceAndNeverRetriesaFailedClose() {
    ScriptedDescriptors calls = new ScriptedDescriptors();
    calls.closes = descriptor -> -5;
    HeldDescriptor held = new HeldDescriptor(calls::close, 9, "the test's descriptor");

    assertThatThrownBy(held::close)
        .isInstanceOf(IOException.class)
        .hasMessage("Cannot close the test's descriptor, errno 5");
    assertThatThrownBy(held::descriptor)
        .isInstanceOf(IllegalStateException.class);
    assertThat(catchingClose(held))
        .isNull();
    assertThat(calls.calls)
        .containsExactly("close 9");
  }

  private static Throwable catchingClose(HeldDescriptor held) {
    try {
      held.close();
      return null;
    } catch (IOException failure) {
      return failure;
    }
  }
}
