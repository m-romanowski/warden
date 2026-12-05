package dev.marcinromanowski.warden.core;

@FunctionalInterface
interface InterruptibleWait {

  boolean done() throws InterruptedException;
}
