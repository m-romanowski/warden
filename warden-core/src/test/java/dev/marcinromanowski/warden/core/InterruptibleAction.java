package dev.marcinromanowski.warden.core;

interface InterruptibleAction {

  void run() throws InterruptedException;
}
