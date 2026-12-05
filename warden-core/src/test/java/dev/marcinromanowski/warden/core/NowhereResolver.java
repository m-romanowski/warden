package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;

final class NowhereResolver {

  static final int DISCARD_PORT = 9;
  private static final int CONNECT_MILLIS = 2_000;

  private NowhereResolver() {
  }

  static ReportingResolver resolver() {
    return ReportedResolver.of((host, port, context, promise) -> promise.succeeded(List.of(address())));
  }

  static InetSocketAddress address() {
    return new InetSocketAddress(InetAddress.getLoopbackAddress(), DISCARD_PORT);
  }

  static void requireNothingListens() throws IOException {
    boolean refused;
    try (Socket probe = new Socket()) {
      probe.connect(address(), CONNECT_MILLIS);
      refused = false;
    } catch (ConnectException nothingListens) {
      refused = true;
    }
    if (!refused) {
      throw new IllegalStateException("Something listens on " + address() + ", the port these rows connect to because nothing"
          + " answers there");
    }
  }
}
