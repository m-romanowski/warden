package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;

final class HeldSocket extends Socket {

  static final String END_OF_STREAM = "end of stream";
  static final String LINGER = "linger";
  static final String CLOSE = "close";

  final CountDownLatch reached = new CountDownLatch(1);
  final CountDownLatch released = new CountDownLatch(1);
  final List<String> calls = new CopyOnWriteArrayList<>();
  private final String held;

  HeldSocket(String held) {
    this.held = held;
  }

  static ServerSocket accepting(HeldSocket socket) throws IOException {
    return new ServerSocket(0, 1, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        if (socket.isBound()) {
          return super.accept();
        }
        implAccept(socket);
        return socket;
      }
    };
  }

  @Override
  public void shutdownOutput() throws IOException {
    holdAt(END_OF_STREAM);
    super.shutdownOutput();
  }

  @Override
  public void setSoLinger(boolean on, int linger) throws SocketException {
    holdAt(LINGER);
    super.setSoLinger(on, linger);
  }

  @Override
  public void close() throws IOException {
    calls.add(CLOSE);
    super.close();
  }

  private void holdAt(String call) {
    calls.add(call);
    if (!call.equals(held)) {
      return;
    }
    reached.countDown();
    boolean interrupted = false;
    while (released.getCount() > 0) {
      try {
        released.await();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
