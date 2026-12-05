package dev.marcinromanowski.warden.core;

interface HeldAnswerOrigin extends AutoCloseable {

  ReportingResolver resolver();

  void answer();

  boolean resetTheConnection(long seconds) throws InterruptedException;
}
