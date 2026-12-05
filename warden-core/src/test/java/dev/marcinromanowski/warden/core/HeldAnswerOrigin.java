package dev.marcinromanowski.warden.core;

import org.eclipse.jetty.util.SocketAddressResolver;

interface HeldAnswerOrigin extends AutoCloseable {

  SocketAddressResolver resolver();

  void answer();

  boolean resetTheConnection(long seconds) throws InterruptedException;
}
