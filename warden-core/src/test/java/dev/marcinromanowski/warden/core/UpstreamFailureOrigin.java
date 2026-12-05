package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;

enum UpstreamFailureOrigin {
  CLOSED_PORT,
  CLOSES_SILENTLY,
  RESETS,
  ANSWERS_GARBAGE,
  ENDS_THE_BODY_EARLY,
  ENDS_INSIDE_ITS_HEAD,
  ENDS_THE_BODY_EARLY_AFTER_A_RESET_PHRASE,
  HOLDS,
  READS_SLOWLY,
  SENDS_ITS_HEAD_AND_HOLDS,
  NO_SUCH_NAME,
  LOOKUP_TIMES_OUT,
  CONNECT_TIMES_OUT;

  RunningOrigin start() throws IOException {
    ServerSocket listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    RunningOrigin running = new RunningOrigin(this, listener);
    if (this == CLOSED_PORT) {
      listener.close();
    } else {
      Thread.ofPlatform()
          .daemon()
          .start(running::serve);
    }
    return running;
  }
}
