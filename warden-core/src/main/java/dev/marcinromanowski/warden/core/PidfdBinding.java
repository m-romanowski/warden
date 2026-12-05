package dev.marcinromanowski.warden.core;

interface PidfdBinding {

  long open(long pid);

  int sendSignal(int descriptor, int signal);

  int poll(int descriptor, int timeoutMillis);

  int close(int descriptor);
}
