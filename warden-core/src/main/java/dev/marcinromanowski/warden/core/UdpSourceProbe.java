package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.Optional;

@FunctionalInterface
interface UdpSourceProbe {

  Optional<InetAddress> sourceFor(InetAddress destination, int port);
}
