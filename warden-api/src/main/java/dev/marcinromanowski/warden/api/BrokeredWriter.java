package dev.marcinromanowski.warden.api;

import java.io.OutputStream;

/**
 * Writes the body of a hook's answer in plain blocking code, on a virtual thread of its own, see {@link BrokeredResponse#writing}.
 * It starts once the head went out, and never for an answer warden discards, so open nothing for it before it runs. Returning ends
 * the body. A throw ends the connection without the last chunk, its text reaches nobody and it can lose the last write, so return
 * after a last word. When the exchange ends first, warden interrupts the thread, and the live call lasts until it returned. So wait
 * with {@code Future.get()} and not with {@code join()}, which no interrupt ends. An interrupted {@code HttpClient.send} cancels its
 * request. An answer that arrives in that very moment stays open, and {@code HttpClient.close()} then waits for it.
 * {@code sendAsync} with a close of the late body avoids that.
 */
@FunctionalInterface
public interface BrokeredWriter {

  /**
   * Writes one body. Each write is one batch and copies its bytes. It blocks until the batch before it was written to the connection.
   * When the exchange ends, a waiting write throws {@link java.io.IOException}, which may be an
   * {@link java.io.InterruptedIOException}, and so does every later one. {@code flush} and {@code close} do nothing, so a returning or
   * throwing writer alone decides the end. The stream is for one thread at a time.
   *
   * @param body takes the body, for example from {@code InputStream.transferTo}
   * @throws Exception to end the answer as a failure
   */
  void write(OutputStream body) throws Exception;

}
