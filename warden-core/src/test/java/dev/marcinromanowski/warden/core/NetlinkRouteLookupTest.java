package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

class NetlinkRouteLookupTest {

  private static final int SEQUENCE = KernelRouteReplies.SEQUENCE;
  private static final int PORT_ID = KernelRouteReplies.PORT_ID;

  @Test
  void asksForTheRouteOfanIpv4TargetWithItsProtocolAndPortInNetworkOrder() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment request = NetlinkRouteLookup.request(arena, InetAddress.ofLiteral("192.0.2.10"), 0x1F90, SEQUENCE);

      assertThat(request.byteSize())
          .isEqualTo(52);
      assertThat(List.of(request.get(JAVA_INT, 0L), (int) request.get(JAVA_SHORT, 4L), (int) request.get(JAVA_SHORT, 6L),
          request.get(JAVA_INT, 8L), Byte.toUnsignedInt(request.get(JAVA_BYTE, 16L)), Byte.toUnsignedInt(request.get(JAVA_BYTE, 17L))))
          .containsExactly(52, 26, 1, SEQUENCE, 2, 32);
      assertThat(bytes(request, 28, 24))
          .containsExactly(8, 0, 1, 0, 192, 0, 2, 10, 5, 0, 27, 0, 6, 0, 0, 0, 6, 0, 29, 0, 0x1F, 0x90, 0, 0);
    }
  }

  @Test
  void asksForTheRouteOfanIpv6TargetWithTheWholeAddress() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment request = NetlinkRouteLookup.request(arena, InetAddress.ofLiteral("2001:db8::10"), 443, SEQUENCE);

      assertThat(request.byteSize())
          .isEqualTo(64);
      assertThat(List.of(Byte.toUnsignedInt(request.get(JAVA_BYTE, 16L)), Byte.toUnsignedInt(request.get(JAVA_BYTE, 17L))))
          .containsExactly(10, 128);
      assertThat(bytes(request, 28, 20))
          .containsExactly(20, 0, 1, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10);
    }
  }

  @ParameterizedTest
  @EnumSource(RouteType.class)
  void readsTheRouteTypeOfTheKernelsAnswer(RouteType type) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment reply = reply(arena, 28, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID);
      reply.set(JAVA_BYTE, NetlinkRouteLookup.RTM_TYPE_OFFSET, (byte) type.ordinal());

      assertThat(NetlinkRouteLookup.answer(reply, 28, 0, SEQUENCE, PORT_ID))
          .isEqualTo(new RouteFound(type));
    }
  }

  @Test
  void refusesEveryAnswerItCannotTrustWithaReasonOfItsOwn() {
    List<String> reasons = new ArrayList<>();
    try (Arena arena = Arena.ofConfined()) {
      reasons.add(reason(reply(arena, 28, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID), 15, 0));
      reasons.add(reason(reply(arena, 40, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID), 28, 0));
      reasons.add(reason(reply(arena, 28, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE + 1, PORT_ID), 28, 0));
      reasons.add(reason(reply(arena, 28, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID + 1), 28, 0));
      reasons.add(reason(reply(arena, 28, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID), 28, 77));
      reasons.add(reason(error(arena, -1), 36, 0));
      reasons.add(reason(reply(arena, 18, NetlinkRouteLookup.NLMSG_ERROR, SEQUENCE, PORT_ID), 18, 0));
      reasons.add(reason(reply(arena, 28, 3, SEQUENCE, PORT_ID), 28, 0));
      reasons.add(reason(reply(arena, 20, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID), 20, 0));
      MemorySegment unknownType = reply(arena, 28, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID);
      unknownType.set(JAVA_BYTE, NetlinkRouteLookup.RTM_TYPE_OFFSET, (byte) 12);
      reasons.add(reason(unknownType, 28, 0));
    }

    assertThat(reasons)
        .containsExactly("route-reply-truncated", "route-reply-truncated", "route-reply-not-ours", "route-reply-not-ours",
            "route-reply-not-ours", "route-error-errno-1", "route-reply-truncated", "route-reply-type-3",
            "route-reply-truncated", "route-type-unknown");
  }

  @ParameterizedTest
  @CsvSource({"22, einval", "13, eacces", "113, ehostunreach", "101, enetunreach"})
  void readsTheErrorsTheKernelAnswersForaRejectRouteOrNoRouteAsaRefusalNamingTheErrno(int errno, String name) {
    try (Arena arena = Arena.ofConfined()) {
      assertThat(NetlinkRouteLookup.answer(error(arena, -errno), 36, 0, SEQUENCE, PORT_ID))
          .isEqualTo(new RouteRefused(name));
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void theKernelAnswersLocalForLoopbackAndUnicastForaDocumentationAddressBehindTheDefaultRoute() {
    NetlinkRouteLookup lookup = new NetlinkRouteLookup();

    assertThat(List.of(lookup.answerFor(InetAddress.ofLiteral("127.0.0.1"), 80), lookup.answerFor(InetAddress.ofLiteral("::1"), 80),
        lookup.answerFor(InetAddress.ofLiteral("192.0.2.1"), 443)))
        .containsExactly(new RouteFound(RouteType.LOCAL), new RouteFound(RouteType.LOCAL), new RouteFound(RouteType.UNICAST));
  }

  private static String reason(MemorySegment reply, long received, int senderPortId) {
    Throwable thrown = catchThrowable(() -> NetlinkRouteLookup.answer(reply, received, senderPortId, SEQUENCE, PORT_ID));
    return thrown instanceof AddressCheckFailure failure ? failure.token() : String.valueOf(thrown);
  }

  private static MemorySegment error(Arena arena, int error) {
    return KernelRouteReplies.error(arena, error);
  }

  private static MemorySegment reply(Arena arena, int length, int type, int sequence, int portId) {
    return KernelRouteReplies.reply(arena, length, type, sequence, portId);
  }

  private static List<Integer> bytes(MemorySegment segment, long from, int count) {
    List<Integer> bytes = new ArrayList<>();
    for (int at = 0; at < count; at++) {
      bytes.add(Byte.toUnsignedInt(segment.get(JAVA_BYTE, from + at)));
    }
    return bytes;
  }
}
