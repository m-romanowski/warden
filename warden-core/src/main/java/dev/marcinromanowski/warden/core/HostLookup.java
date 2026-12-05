package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.UnknownHostException;

@FunctionalInterface
interface HostLookup {

  InetAddress[] lookUp(String host) throws UnknownHostException;
}
