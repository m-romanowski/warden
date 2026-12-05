package dev.marcinromanowski.warden.core;

import java.net.InetAddress;

@FunctionalInterface
interface RouteLookup {

  RouteAnswer answerFor(InetAddress destination, int port);
}
